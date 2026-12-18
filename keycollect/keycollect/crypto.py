"""Криптографические примитивы инструмента сбора (библиотека cryptography).

- aead_encrypt / aead_decrypt — AES-256-GCM, случайный nonce 96 бит,
  associated data привязывает шифртекст к месту (участник, сессия, задание,
  номер блока).
- seal / unseal — шифрование пакета результатов на открытый ключ
  экспериментатора: эфемерный X25519 + HKDF-SHA256 + AES-256-GCM. Участник
  не может прочитать пакет после отправки, канал передачи может быть любым.
- derive_subkey — подключи по назначению (HKDF-SHA256).
- kdf_scrypt — ключ из пароля экспериментатора.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

KEY_LEN = 32
NONCE_LEN = 12
_SEAL_INFO = b"keycollect/package/seal/v1\x00"
_SUBKEY_INFO = b"keycollect/subkey/v1\x00"


class IntegrityError(Exception):
    """Нарушена целостность: тег AEAD не сошёлся или структура повреждена."""


def new_key() -> bytes:
    """Случайный ключ 256 бит."""
    return os.urandom(KEY_LEN)


def aead_encrypt(key: bytes, plaintext: bytes, ad: bytes) -> bytes:
    """AES-256-GCM: возвращает nonce || шифртекст || тег."""
    if len(key) != KEY_LEN:
        raise ValueError("ключ AES-256: ожидается 32 байта")
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, ad)


def aead_decrypt(key: bytes, blob: bytes, ad: bytes) -> bytes:
    """Расшифровка AES-256-GCM; IntegrityError при неверном теге или AD."""
    if len(key) != KEY_LEN:
        raise ValueError("ключ AES-256: ожидается 32 байта")
    if len(blob) < NONCE_LEN + 16:
        raise IntegrityError("шифртекст слишком короткий")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], ad)
    except InvalidTag as exc:
        raise IntegrityError("тег AES-GCM не сошёлся") from exc


def derive_subkey(master: bytes, purpose: str) -> bytes:
    """Подключ 256 бит для назначения purpose (HKDF-SHA256)."""
    if len(master) != KEY_LEN:
        raise ValueError("главный ключ: ожидается 32 байта")
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=None,
                info=_SUBKEY_INFO + purpose.encode("ascii")).derive(master)


def kdf_scrypt(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    """Ключ 256 бит из пароля (scrypt)."""
    return Scrypt(salt=salt, length=KEY_LEN, n=n, r=r, p=p).derive(passphrase.encode("utf-8"))


def x25519_generate() -> tuple[bytes, bytes]:
    """Новая пара ключей X25519: (закрытый, открытый), по 32 байта."""
    priv = X25519PrivateKey.generate()
    return (priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                               serialization.NoEncryption()),
            priv.public_key().public_bytes(serialization.Encoding.Raw,
                                           serialization.PublicFormat.Raw))


def x25519_public(private_raw: bytes) -> bytes:
    """Открытый ключ по закрытому."""
    return X25519PrivateKey.from_private_bytes(private_raw).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _seal_key(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=eph_pub + recipient_pub,
                info=_SEAL_INFO).derive(shared)


def seal(recipient_pub: bytes, plaintext: bytes, ad: bytes) -> bytes:
    """Шифрует данные на открытый ключ X25519 получателя.

    Формат: эфемерный открытый ключ (32) || nonce (12) || шифртекст с тегом.
    """
    if len(recipient_pub) != KEY_LEN:
        raise ValueError("открытый ключ X25519: ожидается 32 байта")
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(serialization.Encoding.Raw,
                                            serialization.PublicFormat.Raw)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pub))
    key = _seal_key(shared, eph_pub, recipient_pub)
    return eph_pub + aead_encrypt(key, plaintext, ad)


def unseal(private_raw: bytes, blob: bytes, ad: bytes) -> bytes:
    """Расшифровывает пакет закрытым ключом X25519 получателя."""
    if len(blob) < KEY_LEN + NONCE_LEN + 16:
        raise IntegrityError("пакет слишком короткий")
    priv = X25519PrivateKey.from_private_bytes(private_raw)
    eph_pub = blob[:KEY_LEN]
    try:
        shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    except ValueError as exc:
        raise IntegrityError("неверный эфемерный ключ пакета") from exc
    key = _seal_key(shared, eph_pub, x25519_public(private_raw))
    return aead_decrypt(key, blob[KEY_LEN:], ad)


def key_id(public_raw: bytes) -> str:
    """Короткий идентификатор открытого ключа (первые 16 hex SHA-256)."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_raw)
    return digest.finalize().hex()[:16]
