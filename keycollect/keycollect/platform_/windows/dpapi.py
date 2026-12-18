"""Защита локального ключа данных — DPAPI в контексте учётной записи участника.

Программа работает с правами обычного пользователя (без администратора),
поэтому используется пользовательская область DPAPI: расшифровать ключ может
только та же учётная запись Windows. Дополнительная энтропия привязывает блок
к назначению.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes

from ..interface import KeyProtector
from ._winbase import ensure_windows

_UI_FORBIDDEN = 0x1
_ENTROPY = b"keycollect/local-data-key/v1"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _blob(data: bytes) -> tuple[_DATA_BLOB, object]:
    buf = ctypes.create_string_buffer(bytes(data), len(data))
    return _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))), buf


class DpapiKeyProtector(KeyProtector):
    """CryptProtectData / CryptUnprotectData (область текущего пользователя)."""

    def __init__(self) -> None:
        ensure_windows()
        self._crypt32 = ctypes.windll.crypt32
        self._k32 = ctypes.windll.kernel32

    def _read(self, blob: _DATA_BLOB) -> bytes:
        out = ctypes.string_at(blob.pbData, int(blob.cbData))
        self._k32.LocalFree(blob.pbData)
        return out

    def protect(self, secret: bytes) -> bytes:
        data, _keep1 = _blob(secret)
        ent, _keep2 = _blob(_ENTROPY)
        out = _DATA_BLOB()
        if not self._crypt32.CryptProtectData(ctypes.byref(data), None, ctypes.byref(ent),
                                              None, None, _UI_FORBIDDEN, ctypes.byref(out)):
            raise ctypes.WinError()
        return self._read(out)

    def unprotect(self, blob: bytes) -> bytes:
        data, _keep1 = _blob(blob)
        ent, _keep2 = _blob(_ENTROPY)
        out = _DATA_BLOB()
        if not self._crypt32.CryptUnprotectData(ctypes.byref(data), None, ctypes.byref(ent),
                                                None, None, _UI_FORBIDDEN, ctypes.byref(out)):
            raise ctypes.WinError()
        return self._read(out)
