"""Подпись Ed25519 (библиотека cryptography).

Ключи — в «сыром» виде: закрытый 32 байта (хранится только на сервере),
открытый 32 байта (задаётся на станции при установке). Подпись — 64 байта.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .interface import Signer, Verifier

KEY_SIZE = 32
SIGNATURE_SIZE = 64


def generate_keypair() -> tuple[bytes, bytes]:
    """Новая пара ключей (закрытый, открытый) в сыром виде."""
    private = Ed25519PrivateKey.generate()
    priv_raw = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub_raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return priv_raw, pub_raw


class Ed25519Signer(Signer):
    def sign(self, private_key: bytes, message: bytes) -> bytes:
        if len(private_key) != KEY_SIZE:
            raise ValueError(f"закрытый ключ Ed25519 должен быть {KEY_SIZE} байт")
        return Ed25519PrivateKey.from_private_bytes(private_key).sign(message)


class Ed25519Verifier(Verifier):
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """True, если подпись верна. Неверный размер ключа — ошибка
        конфигурации станции (ValueError), неверная подпись — False."""
        if len(public_key) != KEY_SIZE:
            raise ValueError(f"открытый ключ Ed25519 должен быть {KEY_SIZE} байт")
        if len(signature) != SIGNATURE_SIZE:
            return False
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        except InvalidSignature:
            return False
        return True
