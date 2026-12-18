"""Криптография и слой хранения шаблонов и политик.

Интерфейсы и исключения импортируются без внешних зависимостей. Реализации
AES-256-GCM (aes_gcm) и Ed25519 (ed25519) требуют библиотеки cryptography
(pip install keyauth[crypto]) и импортируются из своих модулей явно.
Хранение ключа кэша станции — DPAPI (keyauth.platform_, инкремент 3).
"""
from .errors import BindingError, CryptoError, FormatError, IntegrityError, RollbackError
from .interface import AeadCipher, SecureKeyStore, Signer, Verifier

__all__ = [
    "AeadCipher", "Signer", "Verifier", "SecureKeyStore",
    "CryptoError", "IntegrityError", "FormatError", "RollbackError", "BindingError",
]
