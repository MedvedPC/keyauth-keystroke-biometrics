"""Ключи экспериментатора.

Файл keyring.json содержит закрытый ключ X25519 (расшифровка пакетов
участников) и ключ данных (шифрование хранилища экспериментатора и
экспорта с кодами клавиш), зашифрованные AES-256-GCM ключом из пароля
(scrypt; параметры и соль — в файле, входят в associated data). Пароль не
хранится: переменная окружения KEYCOLLECT_LAB_PASSPHRASE или ввод при
запуске. Открытый ключ — в файле открыто, его вписывают в конфигурацию
программы участника.
"""
from __future__ import annotations

import base64
import binascii
import json
import os
from dataclasses import dataclass
from pathlib import Path

from ..crypto import IntegrityError, aead_decrypt, aead_encrypt, derive_subkey, kdf_scrypt, key_id, new_key, x25519_generate, x25519_public
from ..localstore import atomic_write

KEYRING_FORMAT = "keycollect-lab-keyring"
KEYRING_VERSION = 1
MIN_PASSPHRASE_LEN = 12
MAX_KEYRING_BYTES = 16 * 1024


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(v: object, what: str) -> bytes:
    if not isinstance(v, str):
        raise IntegrityError(f"связка ключей: нет поля {what}")
    try:
        return base64.b64decode(v, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise IntegrityError(f"связка ключей: поле {what} не base64") from exc


def _ad(meta: dict) -> bytes:
    return json.dumps(meta, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class LabKeys:
    private_key: bytes
    public_key: bytes
    data_key: bytes

    def subkey(self, purpose: str) -> bytes:
        return derive_subkey(self.data_key, purpose)

    @property
    def key_id(self) -> str:
        return key_id(self.public_key)

    @property
    def public_b64(self) -> str:
        return _b64(self.public_key)


def create_keyring(path: str | Path, passphrase: str, n: int, r: int, p: int) -> LabKeys:
    """Создаёт связку ключей экспериментатора (ошибка, если файл уже есть)."""
    path = Path(path)
    if path.exists():
        raise FileExistsError("связка ключей уже существует")
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValueError(f"пароль: не короче {MIN_PASSPHRASE_LEN} символов")
    priv, pub = x25519_generate()
    data_key = new_key()
    salt = os.urandom(16)
    meta = {"format": KEYRING_FORMAT, "version": KEYRING_VERSION,
            "kdf": {"name": "scrypt", "n": n, "r": r, "p": p, "salt": _b64(salt)},
            "public_key": _b64(pub)}
    kek = kdf_scrypt(passphrase, salt, n, r, p)
    secret = json.dumps({"x25519": _b64(priv), "data_key": _b64(data_key)}).encode("utf-8")
    doc = dict(meta, blob=_b64(aead_encrypt(kek, secret, _ad(meta))))
    atomic_write(path, json.dumps(doc, indent=2).encode("utf-8"))
    return LabKeys(priv, pub, data_key)


def load_keyring(path: str | Path, passphrase: str) -> LabKeys:
    """Открывает связку ключей; IntegrityError при неверном пароле или подмене."""
    path = Path(path)
    if path.stat().st_size > MAX_KEYRING_BYTES:
        raise IntegrityError("связка ключей: файл слишком большой")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError("связка ключей: не разобрана") from exc
    if not isinstance(doc, dict) or set(doc) != {"format", "version", "kdf", "public_key", "blob"}:
        raise IntegrityError("связка ключей: неверный состав")
    if doc["format"] != KEYRING_FORMAT or doc["version"] != KEYRING_VERSION:
        raise IntegrityError("связка ключей: неподдерживаемый формат")
    kdf = doc["kdf"]
    if not isinstance(kdf, dict) or set(kdf) != {"name", "n", "r", "p", "salt"} \
            or kdf["name"] != "scrypt":
        raise IntegrityError("связка ключей: неверные параметры KDF")
    for k in ("n", "r", "p"):
        if isinstance(kdf[k], bool) or not isinstance(kdf[k], int) or not 1 <= kdf[k] <= 2 ** 22:
            raise IntegrityError("связка ключей: неверные параметры KDF")
    meta = {k: doc[k] for k in ("format", "version", "kdf", "public_key")}
    kek = kdf_scrypt(passphrase, _unb64(kdf["salt"], "salt"), kdf["n"], kdf["r"], kdf["p"])
    secret = json.loads(aead_decrypt(kek, _unb64(doc["blob"], "blob"), _ad(meta)))
    priv = _unb64(secret.get("x25519"), "x25519")
    pub = _unb64(doc["public_key"], "public_key")
    data_key = _unb64(secret.get("data_key"), "data_key")
    if len(priv) != 32 or len(data_key) != 32 or x25519_public(priv) != pub:
        raise IntegrityError("связка ключей: ключи не согласованы")
    return LabKeys(priv, pub, data_key)
