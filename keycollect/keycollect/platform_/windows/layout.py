"""Активная раскладка клавиатуры потока окна (GetKeyboardLayout)."""
from __future__ import annotations

import ctypes
from ctypes import wintypes

from ..interface import LayoutProbe
from ._winbase import ensure_windows


class WindowsLayoutProbe(LayoutProbe):
    """Младшее слово HKL текущего потока — идентификатор языка (0x0419 — русский)."""

    def __init__(self) -> None:
        ensure_windows()
        self._user32 = ctypes.windll.user32
        self._user32.GetKeyboardLayout.argtypes = [wintypes.DWORD]
        self._user32.GetKeyboardLayout.restype = ctypes.c_void_p

    def current_lang_id(self) -> int | None:
        hkl = self._user32.GetKeyboardLayout(0)
        if not hkl:
            return None
        return int(hkl) & 0xFFFF
