"""Запасной захват клавиатуры средствами tkinter и режим разработки.

TkKeySource — привязки <KeyPress>/<KeyRelease> поля ввода; отметка времени —
часы платформы (QPC на Windows) в обработчике Tk. На Windows event.keycode —
виртуальный код клавиши. Скан-код и признак расширенной клавиши tkinter не
передаёт (пишутся 0), автоповтор определяется как повторное нажатие без
отпускания. Используется, если подклассирование окна не прошло самопроверку
(capture_method = "tk"); способ захвата записывается в заголовок записи.

Режим разработки (allow_non_windows_dev, не для сбора): на Linux keycode —
код X11, поэтому виртуальный код подбирается по keysym (латиница, кириллица
по позиции ЙЦУКЕН, цифры, пробел, Enter, Backspace, Shift, Ctrl).
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

from ..events import CharEvent, RawKeyEvent
from .interface import HighResClock, KeyCallback, KeyProtector, KeySource, LayoutCallback, LayoutProbe

_RU = "йцукенгшщзхъфывапролджэячсмитьбю"
_US_VK = [0x51, 0x57, 0x45, 0x52, 0x54, 0x59, 0x55, 0x49, 0x4F, 0x50, 0xDB, 0xDD,
          0x41, 0x53, 0x44, 0x46, 0x47, 0x48, 0x4A, 0x4B, 0x4C, 0xBA, 0xDE,
          0x5A, 0x58, 0x43, 0x56, 0x42, 0x4E, 0x4D, 0xBC, 0xBE]
_NAMED = {"space": 0x20, "Return": 0x0D, "BackSpace": 0x08, "Delete": 0x2E,
          "Shift_L": 0x10, "Shift_R": 0x10, "Control_L": 0x11, "Control_R": 0x11,
          "Alt_L": 0x12, "Alt_R": 0x12, "Tab": 0x09, "Caps_Lock": 0x14,
          "period": 0xBF, "comma": 0xBF, "minus": 0xBD}


def dev_keysym_to_vk(keysym: str, char: str) -> int:
    """Виртуальный код по keysym/символу для режима разработки (не Windows)."""
    if keysym in _NAMED:
        return _NAMED[keysym]
    if len(char) == 1:
        low = char.lower()
        if low in _RU:
            return _US_VK[_RU.index(low)]
        if "a" <= low <= "z" or "0" <= low <= "9":
            return ord(low.upper())
    return 0


class TkKeySource(KeySource):
    """Привязки tkinter к полю ввода; отметка — часы платформы в обработчике."""
    method = "tk"

    def __init__(self, clock: HighResClock) -> None:
        self._clock = clock
        self._cb: KeyCallback | None = None
        self._widget = None
        self._binds: list[tuple[str, str]] = []
        self._down: set[int] = set()
        self._win = sys.platform == "win32"

    def attach(self, widget: object, on_event: KeyCallback,
               on_layout: LayoutCallback | None = None) -> None:
        self._widget, self._cb = widget, on_event
        self._binds = [
            ("<KeyPress>", widget.bind("<KeyPress>", self._press, add="+")),
            ("<KeyRelease>", widget.bind("<KeyRelease>", self._release, add="+")),
        ]

    def detach(self) -> None:
        if self._widget is not None:
            for seq, bid in self._binds:
                try:
                    self._widget.unbind(seq, bid)
                except Exception:   # виджет уже уничтожен
                    self._binds = []
        self._binds, self._cb, self._widget = [], None, None
        self._down.clear()

    def _vk(self, event) -> int:
        if self._win:
            return int(event.keycode) & 0xFF
        return dev_keysym_to_vk(str(event.keysym), str(event.char or ""))

    def _press(self, event) -> None:
        t = self._clock.now_ticks()
        if self._cb is None:
            return
        vk = self._vk(event)
        self._cb(RawKeyEvent(True, vk, 0, False, vk in self._down, t))
        self._down.add(vk)
        ch = str(event.char or "")
        if len(ch) == 1:
            self._cb(CharEvent(ord(ch) & 0xFFFF, t))

    def _release(self, event) -> None:
        t = self._clock.now_ticks()
        if self._cb is None:
            return
        vk = self._vk(event)
        self._down.discard(vk)
        self._cb(RawKeyEvent(False, vk, 0, False, False, t))


class PerfCounterClock(HighResClock):
    """time.perf_counter_ns (на Windows основан на QPC); для режима разработки."""

    def now_ticks(self) -> int:
        return time.perf_counter_ns()

    def frequency(self) -> int:
        return 1_000_000_000


class NullLayoutProbe(LayoutProbe):
    """Раскладка неизвестна (режим разработки)."""

    def current_lang_id(self) -> int | None:
        return None


class DevFileKeyProtector(KeyProtector):
    """Режим разработки: ключ хранится без защиты ОС. Для сбора не использовать."""

    def __init__(self, marker_dir: Path) -> None:
        self._marker = marker_dir

    def protect(self, secret: bytes) -> bytes:
        return b"DEVPLAIN" + secret

    def unprotect(self, blob: bytes) -> bytes:
        if not blob.startswith(b"DEVPLAIN"):
            raise ValueError("ключ создан не в режиме разработки")
        return blob[8:]
