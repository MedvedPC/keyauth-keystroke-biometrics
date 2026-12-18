"""Часы QueryPerformanceCounter.

Частота QPC постоянна в пределах работы системы; служба и агент на одной
машине получают одинаковую частоту, поэтому отдельная синхронизация не нужна.
НЕ ПРОВЕРЕНО на целевой ОС (разработка велась на Linux).
"""
from __future__ import annotations

import ctypes

from ..interface import HighResClock
from ._winbase import ensure_windows


class WindowsHighResClock(HighResClock):
    def __init__(self) -> None:
        ensure_windows()
        self._k32 = ctypes.windll.kernel32
        self._freq = self._query(self._k32.QueryPerformanceFrequency)

    @staticmethod
    def _query(fn) -> int:
        value = ctypes.c_int64()
        if not fn(ctypes.byref(value)):
            raise ctypes.WinError()
        return int(value.value)

    def now_ticks(self) -> int:
        return self._query(self._k32.QueryPerformanceCounter)

    def frequency(self) -> int:
        return self._freq
