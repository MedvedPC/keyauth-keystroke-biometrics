"""Защищённое хранение ключа кэша — DPAPI (CryptProtectData/CryptUnprotectData).

Служба работает под SYSTEM, поэтому используется машинная область защиты
(CRYPTPROTECT_LOCAL_MACHINE). Усиление — TPM (описывается в записке).
НЕ ПРОВЕРЕНО на целевой ОС.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes

from ...crypto.interface import SecureKeyStore
from ._winbase import ensure_windows

_LOCAL_MACHINE = 0x4


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _blob(data: bytes) -> "_DATA_BLOB":
    buf = ctypes.create_string_buffer(bytes(data), len(data))
    return _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))


def _read(blob: "_DATA_BLOB") -> bytes:
    size = int(blob.cbData)
    out = ctypes.string_at(blob.pbData, size)
    ctypes.windll.kernel32.LocalFree(blob.pbData)
    return out


class DpapiKeyStore(SecureKeyStore):
    def __init__(self) -> None:
        ensure_windows()
        self._crypt32 = ctypes.windll.crypt32

    def protect(self, secret: bytes) -> bytes:
        out = _DATA_BLOB()
        if not self._crypt32.CryptProtectData(ctypes.byref(_blob(secret)), None, None,
                                              None, None, _LOCAL_MACHINE, ctypes.byref(out)):
            raise ctypes.WinError()
        return _read(out)

    def unprotect(self, blob: bytes) -> bytes:
        out = _DATA_BLOB()
        if not self._crypt32.CryptUnprotectData(ctypes.byref(_blob(blob)), None, None,
                                                None, None, _LOCAL_MACHINE, ctypes.byref(out)):
            raise ctypes.WinError()
        return _read(out)
