"""Часы QueryPerformanceCounter.

Отметка берётся вызовом QueryPerformanceCounter прямо в оконной процедуре,
а не из времени сообщения (GetMessageTime): у последнего шаг системного
таймера ≈15,6 мс (решение project_context.md).
"""
from __future__ import annotations

import ctypes

from ..interface import HighResClock
from ._winbase import ensure_windows


class WindowsClock(HighResClock):
    """QueryPerformanceCounter / QueryPerformanceFrequency."""

    def __init__(self) -> None:
        ensure_windows()
        self._k32 = ctypes.windll.kernel32
        self._value = ctypes.c_int64()
        self._freq = self._query(self._k32.QueryPerformanceFrequency)

    def _query(self, fn) -> int:
        if not fn(ctypes.byref(self._value)):
            raise ctypes.WinError()
        return int(self._value.value)

    def now_ticks(self) -> int:
        return self._query(self._k32.QueryPerformanceCounter)

    def frequency(self) -> int:
        return self._freq
