"""AEAD-шифрование AES-256-GCM (библиотека cryptography).

Формат блока: формат(1 байт) | nonce(12 байт) | шифртекст | тег(16 байт).
Nonce — 96 случайных бит из os.urandom для каждого шифрования; при ключе,
используемом только для кэша одной станции, вероятность повтора nonce
пренебрежимо мала. Associated data не шифруется, но защищается тегом:
расшифрование с другим AD завершается IntegrityError.
"""
from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import FormatError, IntegrityError
from .interface import AeadCipher

KEY_SIZE = 32          # AES-256
NONCE_SIZE = 12
TAG_SIZE = 16
_FORMAT = 1


def generate_key() -> bytes:
    """Новый случайный 256-битный ключ."""
    return AESGCM.generate_key(bit_length=KEY_SIZE * 8)


class AesGcmCipher(AeadCipher):
    """AES-256-GCM со случайным nonce."""

    def encrypt(self, key: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
        _check_key(key)
        nonce = os.urandom(NONCE_SIZE)
        ct = AESGCM(key).encrypt(nonce, plaintext, associated_data)
        return bytes([_FORMAT]) + nonce + ct

    def decrypt(self, key: bytes, ciphertext: bytes, associated_data: bytes) -> bytes:
        _check_key(key)
        if len(ciphertext) < 1 + NONCE_SIZE + TAG_SIZE:
            raise FormatError("блок AEAD слишком короткий")
        if ciphertext[0] != _FORMAT:
            raise FormatError("неподдерживаемый формат блока AEAD")
        nonce = ciphertext[1:1 + NONCE_SIZE]
        try:
            return AESGCM(key).decrypt(nonce, ciphertext[1 + NONCE_SIZE:], associated_data)
        except InvalidTag as exc:
            raise IntegrityError("нарушена целостность блока AEAD") from exc


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise ValueError(f"ключ AES-256 должен быть {KEY_SIZE} байт")
