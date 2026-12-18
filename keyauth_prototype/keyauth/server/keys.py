"""Ключи сервера управления: подпись артефактов и защита хранимых данных.

Связка ключей (keyring) — один файл JSON, в котором зашифрованы:
- закрытый ключ Ed25519 для подписи шаблонов и политик;
- ключ данных (256 бит), из которого HKDF-SHA256 выводит подключи по
  назначению: шифрование шаблонов в БД, шифрование пулов векторов,
  шифрование деталей журнала, HMAC цепочки журнала, шифрование секретов TOTP
  администраторов. Разделение назначений
  не позволяет использовать один ключ в двух ролях.

Ключ шифрования связки (KEK) выводится из пароля функцией scrypt (параметры
и соль хранятся в файле); содержимое шифруется AES-256-GCM, associated data —
заголовок файла (формат, параметры KDF), поэтому подмена параметров ломает
тег. Пароль в конфигурации и коде не хранится: переменная окружения или ввод
при запуске. Файл создаётся с правами 0600.

Доступ к ключам — через интерфейс KeyProvider, чтобы связку можно было
заменить аппаратным модулем (HSM, PKCS#11) или отдельным процессом подписи
без изменения остального кода (направление развития).
"""
from __future__ import annotations

import base64
import binascii
import json
import os
from abc import ABC, abstractmethod

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from ..crypto.ed25519 import Ed25519Signer
from ..crypto.errors import FormatError, IntegrityError
from ..crypto.interface import Signer

KEYRING_FORMAT = 1
_KEYRING_AD = b"keyauth/server/keyring/v1\x00"
_HKDF_INFO = b"keyauth/server/subkey/v1\x00"
PURPOSES = frozenset({"template", "pool", "log-enc", "log-mac", "totp"})
DEFAULT_SCRYPT = {"n": 2 ** 17, "r": 8, "p": 1}
MIN_PASSPHRASE_LEN = 12


class KeyProvider(ABC):
    """Источник ключей сервера."""

    @abstractmethod
    def signer(self) -> Signer: ...

    @abstractmethod
    def signing_key(self) -> bytes:
        """Ключ (или дескриптор ключа) для Signer.sign."""

    @abstractmethod
    def public_key(self) -> bytes:
        """Открытый ключ Ed25519 (32 байта) для установки на станциях."""

    @abstractmethod
    def subkey(self, purpose: str) -> bytes:
        """Подключ 256 бит для назначения из PURPOSES."""


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: object, name: str) -> bytes:
    if not isinstance(text, str):
        raise FormatError(f"связка ключей: поле {name} отсутствует")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FormatError(f"связка ключей: поле {name} не base64") from exc


def _kek(passphrase: str, salt: bytes, params: dict) -> bytes:
    return Scrypt(salt=salt, length=32, n=params["n"], r=params["r"],
                  p=params["p"]).derive(passphrase.encode("utf-8"))


def _header_ad(header: dict) -> bytes:
    return _KEYRING_AD + json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


class Keyring(KeyProvider):
    def __init__(self, signing_private: bytes, data_key: bytes) -> None:
        if len(signing_private) != 32 or len(data_key) != 32:
            raise ValueError("связка ключей: неверная длина ключа")
        self._priv = signing_private
        self._data = data_key
        self._pub = Ed25519PrivateKey.from_private_bytes(signing_private).public_key() \
            .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self._signer = Ed25519Signer()

    # --- KeyProvider ---
    def signer(self) -> Signer:
        return self._signer

    def signing_key(self) -> bytes:
        return self._priv

    def public_key(self) -> bytes:
        return self._pub

    def subkey(self, purpose: str) -> bytes:
        if purpose not in PURPOSES:
            raise ValueError(f"неизвестное назначение ключа: {purpose!r}")
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=_HKDF_INFO + purpose.encode("ascii")).derive(self._data)

    # --- файл ---
    @classmethod
    def generate(cls) -> "Keyring":
        priv = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption())
        return cls(priv, AESGCM.generate_key(bit_length=256))

    def dump(self, passphrase: str, scrypt_params: dict | None = None) -> bytes:
        """Сериализация связки, зашифрованной паролем."""
        if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE_LEN:
            raise ValueError(f"пароль связки ключей: не короче {MIN_PASSPHRASE_LEN} символов")
        params = dict(scrypt_params or DEFAULT_SCRYPT)
        salt = os.urandom(16)
        header = {"format": KEYRING_FORMAT, "kdf": "scrypt", "n": params["n"],
                  "r": params["r"], "p": params["p"], "salt": _b64(salt)}
        nonce = os.urandom(12)
        secret = json.dumps({"ed25519": _b64(self._priv), "data": _b64(self._data)}).encode()
        ct = AESGCM(_kek(passphrase, salt, params)).encrypt(nonce, secret, _header_ad(header))
        return json.dumps({"header": header, "nonce": _b64(nonce), "ct": _b64(ct)},
                          indent=2).encode("utf-8")

    @classmethod
    def load_bytes(cls, raw: bytes, passphrase: str) -> "Keyring":
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise FormatError("связка ключей: не JSON") from exc
        if not isinstance(obj, dict) or not isinstance(obj.get("header"), dict):
            raise FormatError("связка ключей: неверная структура")
        header = obj["header"]
        if header.get("format") != KEYRING_FORMAT or header.get("kdf") != "scrypt":
            raise FormatError("связка ключей: неподдерживаемый формат")
        params = {k: header.get(k) for k in ("n", "r", "p")}
        if not all(isinstance(v, int) and v > 0 for v in params.values()) \
                or params["n"] < 2 ** 14 or params["n"] > 2 ** 22:
            raise FormatError("связка ключей: недопустимые параметры scrypt")
        salt = _unb64(header.get("salt"), "salt")
        nonce = _unb64(obj.get("nonce"), "nonce")
        ct = _unb64(obj.get("ct"), "ct")
        try:
            secret = AESGCM(_kek(passphrase, salt, params)).decrypt(nonce, ct, _header_ad(header))
        except InvalidTag as exc:
            raise IntegrityError("связка ключей: неверный пароль или файл повреждён") from exc
        data = json.loads(secret)
        return cls(_unb64(data.get("ed25519"), "ed25519"), _unb64(data.get("data"), "data"))

    def save(self, path: str, passphrase: str, scrypt_params: dict | None = None) -> None:
        """Записывает связку в новый файл с правами 0600 (существующий не перезаписывается)."""
        raw = self.dump(passphrase, scrypt_params)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)

    @classmethod
    def load(cls, path: str, passphrase: str) -> "Keyring":
        with open(path, "rb") as fh:
            return cls.load_bytes(fh.read(), passphrase)


def passphrase_from_env(var_name: str) -> str | None:
    """Пароль связки из переменной окружения (None, если не задан)."""
    value = os.environ.get(var_name)
    return value if value else None
