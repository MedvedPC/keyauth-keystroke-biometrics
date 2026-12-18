"""Кэш шаблонов, политик и недавних векторов на станции.

В кэше хранятся подписанные сервером артефакты (шаблоны, политика),
зашифрованные AES-256-GCM ключом кэша; ключ защищён DPAPI в контексте службы
(SecureKeyStore). Associated data шифрования привязывает блок к пользователю,
режиму, версии и станции (keyauth.crypto.artifacts), поэтому блок нельзя
незаметно подменить или перенести на другую запись. При загрузке подпись
проверяется повторно, проверяются привязка и монотонность версии (защита от
отката). Недавние принятые векторы (защита от повтора записи, решение от
05.10.2026) хранятся тем же способом. Служебные данные инкремента 4 — окна
периода обучения, буфер адаптации, исходящая очередь журнала аудита —
хранятся методами save_data/load_data (AEAD, AD = пользователь, станция, имя
записи).

Версия нужна для построения AD при расшифровании, но до него неизвестна,
поэтому хранится открытым 8-байтовым префиксом блока; поскольку та же версия
входит в AD, подмена префикса ломает тег AEAD. Байтовое хранилище абстрактно
(ByteStore): на станции — файлы, в тестах — словарь. Нарушение целостности
кэша поднимается наверх как IntegrityError (служба решает: запрос с сервера,
при его недоступности — закрытый отказ по политике).
"""
from __future__ import annotations

import json
import os
import re
import struct
from abc import ABC, abstractmethod
from typing import Callable, Optional

from ..crypto.aes_gcm import generate_key
from ..crypto.artifacts import (
    open_policy, open_template, policy_associated_data, seal,
    template_associated_data, unseal,
)
from ..crypto.errors import CryptoError, IntegrityError
from ..crypto.interface import AeadCipher, SecureKeyStore, Verifier
from ..model.policy import Policy
from ..model.template import Template
from .audit import AuditKind, AuditLog

_KEY_NAME = "cache.key"
_RECENT_AD = b"keyauth/cache/recent/v1\x00"
_DATA_AD = b"keyauth/cache/data/v1\x00"
_VER = struct.Struct(">Q")
_NAME_RE = re.compile(r"^[a-z0-9_.]{1,64}$")


class ByteStore(ABC):
    @abstractmethod
    def read(self, name: str) -> Optional[bytes]: ...

    @abstractmethod
    def write(self, name: str, data: bytes) -> None: ...

    @abstractmethod
    def delete(self, name: str) -> None: ...


class DictByteStore(ByteStore):
    """Хранилище в памяти (тесты, автономный запуск)."""

    def __init__(self) -> None:
        self._data: dict[str, bytes] = {}

    def read(self, name: str) -> Optional[bytes]:
        return self._data.get(name)

    def write(self, name: str, data: bytes) -> None:
        self._data[name] = data

    def delete(self, name: str) -> None:
        self._data.pop(name, None)


class FileByteStore(ByteStore):
    """Хранилище в каталоге кэша станции (права на каталог — только SYSTEM,
    задаются при установке). Запись атомарна: временный файл + замена."""

    def __init__(self, directory: str) -> None:
        self._dir = os.path.abspath(directory)
        os.makedirs(self._dir, mode=0o700, exist_ok=True)

    def _path(self, name: str) -> str:
        if not _NAME_RE.fullmatch(name):
            raise ValueError("недопустимое имя записи кэша")
        return os.path.join(self._dir, name)

    def read(self, name: str) -> Optional[bytes]:
        try:
            with open(self._path(name), "rb") as fh:
                return fh.read()
        except FileNotFoundError:
            return None

    def write(self, name: str, data: bytes) -> None:
        path = self._path(name)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def delete(self, name: str) -> None:
        try:
            os.remove(self._path(name))
        except FileNotFoundError:
            pass


class StationCache:
    def __init__(self, store: ByteStore, cipher: AeadCipher, keystore: SecureKeyStore,
                 verifier: Verifier, server_public_key: bytes, *,
                 user_id: str, station_id: str, audit: AuditLog) -> None:
        self._store = store
        self._cipher = cipher
        self._keystore = keystore
        self._verifier = verifier
        self._pubkey = server_public_key
        self._user = user_id
        self._station = station_id
        self._audit = audit
        self._key: Optional[bytes] = None

    # --- ключ кэша (DPAPI) ---
    def _cache_key(self) -> bytes:
        if self._key is not None:
            return self._key
        protected = self._store.read(_KEY_NAME)
        if protected is None:
            key = generate_key()
            self._store.write(_KEY_NAME, self._keystore.protect(key))
        else:
            key = self._keystore.unprotect(protected)
        self._key = key
        return key

    # --- общий механизм версия-префикс + AEAD ---
    def _seal_versioned(self, name: str, version: int, plaintext: bytes,
                        ad_for: Callable[[int], bytes]) -> None:
        sealed = seal(self._cipher, self._cache_key(), plaintext, ad_for(version))
        self._store.write(name, _VER.pack(version) + sealed)

    def _unseal_versioned(self, name: str, ad_for: Callable[[int], bytes],
                          what: str) -> Optional[bytes]:
        raw = self._store.read(name)
        if raw is None:
            return None
        if len(raw) < _VER.size:
            self._audit.emit(AuditKind.CACHE_INTEGRITY, item=what, reason="short")
            raise IntegrityError(f"блок кэша {what} повреждён")
        (version,) = _VER.unpack(raw[:_VER.size])
        try:
            return unseal(self._cipher, self._cache_key(), raw[_VER.size:], ad_for(version))
        except CryptoError:     # IntegrityError (тег) или FormatError (структура блока)
            self._audit.emit(AuditKind.CACHE_INTEGRITY, item=what, reason="aead")
            raise

    # --- политика ---
    def save_policy(self, signed_blob: bytes) -> Policy:
        current = self.load_policy()
        accepted = current.version if current else None
        policy = open_policy(signed_blob, self._verifier, self._pubkey, accepted_version=accepted)
        self._seal_versioned("policy.art", policy.version, signed_blob,
                             lambda v: policy_associated_data(v, self._station))
        return policy

    def load_policy(self) -> Optional[Policy]:
        blob = self._unseal_versioned(
            "policy.art", lambda v: policy_associated_data(v, self._station), "policy")
        if blob is None:
            return None
        try:
            return open_policy(blob, self._verifier, self._pubkey, accepted_version=None)
        except CryptoError:
            self._audit.emit(AuditKind.CACHE_INTEGRITY, item="policy", reason="artifact")
            raise

    def discard_policy(self) -> None:
        """Удаляет испорченную политику (перед получением с сервера)."""
        self._store.delete("policy.art")

    # --- шаблоны ---
    def save_template(self, signed_blob: bytes, mode: str) -> Template:
        current = self.load_template(mode)
        accepted = current.version if current else None
        template = open_template(signed_blob, self._verifier, self._pubkey,
                                 user_id=self._user, station_id=self._station,
                                 mode=mode, accepted_version=accepted)
        self._seal_versioned(
            f"{mode}.art", template.version, signed_blob,
            lambda v: template_associated_data(self._user, mode, v, self._station))
        return template

    def load_template(self, mode: str) -> Optional[Template]:
        blob = self._unseal_versioned(
            f"{mode}.art",
            lambda v: template_associated_data(self._user, mode, v, self._station), "template")
        if blob is None:
            return None
        try:
            return open_template(blob, self._verifier, self._pubkey, user_id=self._user,
                                 station_id=self._station, mode=mode, accepted_version=None)
        except CryptoError:
            self._audit.emit(AuditKind.CACHE_INTEGRITY, item="template", reason="artifact")
            raise

    def discard_template(self, mode: str) -> None:
        """Удаляет испорченный шаблон и связанные недавние векторы."""
        self._store.delete(f"{mode}.art")
        self._store.delete(f"recent_{mode}.blob")

    # --- служебные данные (обучение, адаптация, очередь аудита) ---
    def _data_ad(self, name: str) -> bytes:
        return _DATA_AD + template_associated_data(self._user, name, 0, self._station)

    def save_data(self, name: str, obj: object) -> None:
        """Шифрует и сохраняет JSON-совместимый объект под именем name."""
        if not _NAME_RE.fullmatch(name):
            raise ValueError("недопустимое имя записи кэша")
        payload = json.dumps(obj, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self._seal_versioned(f"data_{name}.blob", 0, payload, lambda v: self._data_ad(name))

    def load_data(self, name: str) -> Optional[object]:
        """Загружает объект; None, если записи нет. IntegrityError при порче."""
        if not _NAME_RE.fullmatch(name):
            raise ValueError("недопустимое имя записи кэша")
        payload = self._unseal_versioned(f"data_{name}.blob",
                                         lambda v: self._data_ad(name), "data")
        return None if payload is None else json.loads(payload)

    def delete_data(self, name: str) -> None:
        if not _NAME_RE.fullmatch(name):
            raise ValueError("недопустимое имя записи кэша")
        self._store.delete(f"data_{name}.blob")

    # --- недавние принятые векторы ---
    def save_recent(self, mode: str, version: int, vectors: list) -> None:
        payload = json.dumps({"vectors": vectors}, separators=(",", ":")).encode("utf-8")
        self._seal_versioned(
            f"recent_{mode}.blob", version, payload,
            lambda v: _RECENT_AD + template_associated_data(self._user, mode, v, self._station))

    def load_recent(self, mode: str, version: int) -> list:
        try:
            payload = self._unseal_versioned(
                f"recent_{mode}.blob",
                lambda v: _RECENT_AD + template_associated_data(self._user, mode, v, self._station),
                "recent")
        except CryptoError:
            return []       # другая версия шаблона или повреждение — начинаем набор заново
        if payload is None:
            return []
        raw = self._store.read(f"recent_{mode}.blob")
        (stored_version,) = _VER.unpack(raw[:_VER.size])
        if stored_version != version:
            return []
        return json.loads(payload).get("vectors", [])
