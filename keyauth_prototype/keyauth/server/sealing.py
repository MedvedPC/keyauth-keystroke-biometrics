"""Шифрование записей БД сервера (AES-256-GCM).

Каждая зашифрованная запись привязана associated data к своему месту: виду
записи и ключевым полям строки (пользователь, станция, режим, версия или
случайный идентификатор записи). Перенос блока в другую строку или подмена
ключевых полей ломают тег AEAD. Поля AD кодируются однозначно: строка —
длина (4 байта) и UTF-8, целое — 8 байт без знака.
"""
from __future__ import annotations

import struct

from ..crypto.aes_gcm import AesGcmCipher

_CONTEXT = b"keyauth/server/db/v1\x00"


def encode_ad(*items: str | int | None) -> bytes:
    """Однозначное кодирование полей associated data."""
    out = bytearray(_CONTEXT)
    for item in items:
        if item is None:
            out += b"n"
        elif isinstance(item, str):
            raw = item.encode("utf-8")
            out += b"s" + struct.pack(">I", len(raw)) + raw
        elif isinstance(item, int) and not isinstance(item, bool) and item >= 0:
            out += b"i" + struct.pack(">Q", item)
        else:
            raise ValueError("поле AD: ожидается строка, неотрицательное целое или None")
    return bytes(out)


class Sealer:
    """Шифрование записей одного назначения (ключ — подключ связки ключей)."""

    def __init__(self, key: bytes) -> None:
        self._key = key
        self._cipher = AesGcmCipher()

    def seal(self, plaintext: bytes, *ad: str | int | None) -> bytes:
        return self._cipher.encrypt(self._key, plaintext, encode_ad(*ad))

    def open(self, sealed: bytes, *ad: str | int | None) -> bytes:
        """Расшифрование; IntegrityError при нарушении целостности или привязки."""
        return self._cipher.decrypt(self._key, bytes(sealed), encode_ad(*ad))
