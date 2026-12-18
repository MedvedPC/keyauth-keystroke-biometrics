"""Абстрактные интерфейсы криптографии и защищённого хранилища ключа.

Реализации: AES-256-GCM (aes_gcm) и Ed25519 (ed25519) через библиотеку cryptography
(кросс-платформенно). Хранение ключа кэша станции — DPAPI в контексте службы
(платформозависимо, реализуется в keyauth.platform_); усиление — TPM.
"""
from __future__ import annotations

from abc import ABC, abstractmethod


class AeadCipher(ABC):
    """Шифрование с аутентификацией (AEAD). associated_data — идентификатор
    пользователя, версия шаблона, идентификатор станции."""

    @abstractmethod
    def encrypt(self, key: bytes, plaintext: bytes, associated_data: bytes) -> bytes: ...

    @abstractmethod
    def decrypt(self, key: bytes, ciphertext: bytes, associated_data: bytes) -> bytes:
        """Бросает IntegrityError, если тег не сходится (данные или AD изменены)."""


class Signer(ABC):
    @abstractmethod
    def sign(self, private_key: bytes, message: bytes) -> bytes: ...


class Verifier(ABC):
    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...


class SecureKeyStore(ABC):
    """Защищённое хранение ключа кэша станции (DPAPI; усиление — TPM)."""

    @abstractmethod
    def protect(self, secret: bytes) -> bytes: ...

    @abstractmethod
    def unprotect(self, blob: bytes) -> bytes: ...
