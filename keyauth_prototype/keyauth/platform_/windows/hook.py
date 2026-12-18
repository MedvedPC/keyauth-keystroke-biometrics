"""Низкоуровневый перехват клавиатуры WH_KEYBOARD_LL.

Код клавиши отображается в класс сразу в обработчике (keyclasses.classify_vk);
наружу выдаётся KeyEvent без кода клавиши, с отметкой времени в тиках
QueryPerformanceCounter (поле t) и флагом injected из LLKHF_INJECTED. Отметка
времени берётся в обработчике, а не из сообщения (GetMessageTime), из-за шага
системного таймера. Обработчик выполняет минимум работы и быстро возвращает
управление цепочке хуков.

НЕ ПРОВЕРЕНО на целевой ОС. Требуется работающий цикл сообщений в потоке хука.

Автоповтор (повторное нажатие уже нажатой клавиши) наружу НЕ передаётся:
удержание клавиши в ритме не участвует, а в оконных признаках повторное
нажатие без пары с отпусканием выглядит потерянным отпусканием (находка
13.12.2026 — до 30 % ложных дефектов на свободном наборе). Учёт ведётся по
виртуальному коду, поэтому левый/правый Shift и стрелки не смешиваются.
Экран проверки отбрасывает повторные нажатия так же (screen_app.on_down).
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
from typing import Callable

from ...events import KeyEvent
from ...keyclasses import classify_vk
from ..interface import KeyboardHook
from ._winbase import ensure_windows

WH_KEYBOARD_LL = 13
WM_KEYDOWN, WM_KEYUP = 0x0100, 0x0101
WM_SYSKEYDOWN, WM_SYSKEYUP = 0x0104, 0x0105
LLKHF_INJECTED = 0x10
_DOWN = {WM_KEYDOWN, WM_SYSKEYDOWN}
_UP = {WM_KEYUP, WM_SYSKEYUP}


class _KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD),
                ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(wintypes.ULONG))]


_HOOKPROC = ctypes.CFUNCTYPE(ctypes.c_long, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)


class WindowsKeyboardHook(KeyboardHook):
    def __init__(self) -> None:
        ensure_windows()
        self._user32 = ctypes.windll.user32
        self._k32 = ctypes.windll.kernel32
        self._user32.SetWindowsHookExW.restype = ctypes.c_void_p
        self._user32.SetWindowsHookExW.argtypes = [ctypes.c_int, _HOOKPROC,
                                                   ctypes.c_void_p, wintypes.DWORD]
        self._user32.CallNextHookEx.restype = ctypes.c_long
        self._user32.CallNextHookEx.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                                wintypes.WPARAM, wintypes.LPARAM]
        self._handle = None
        self._proc = None
        self._cb: Callable[[KeyEvent], None] | None = None
        self._pressed: set[int] = set()          # нажатые VK: отсекает автоповтор

    def start(self, on_event: Callable[[KeyEvent], None]) -> None:
        self._cb = on_event
        self._proc = _HOOKPROC(self._dispatch)
        # Для WH_KEYBOARD_LL обработчик находится в текущем процессе,
        # поэтому hMod = NULL; GetModuleHandleW(None) на pythonw даёт WinError 126.
        self._handle = self._user32.SetWindowsHookExW(
            WH_KEYBOARD_LL, self._proc, None, 0)
        if not self._handle:
            raise ctypes.WinError()

    def stop(self) -> None:
        if self._handle:
            self._user32.UnhookWindowsHookEx(self._handle)
            self._handle = None
        self._pressed.clear()

    def _dispatch(self, code, wparam, lparam):
        try:
            if code == 0 and self._cb is not None:
                info = ctypes.cast(lparam, ctypes.POINTER(_KBDLLHOOKSTRUCT)).contents
                is_down = wparam in _DOWN
                if is_down or wparam in _UP:
                    vk = int(info.vkCode)
                    if is_down:
                        if vk in self._pressed:      # автоповтор — не передаём
                            return 0
                        self._pressed.add(vk)
                    else:
                        self._pressed.discard(vk)
                    ticks = ctypes.c_int64()
                    self._k32.QueryPerformanceCounter(ctypes.byref(ticks))
                    self._cb(KeyEvent(
                        key_class=classify_vk(vk),
                        is_down=is_down,
                        t=float(ticks.value),
                        injected=bool(info.flags & LLKHF_INJECTED),
                    ))
        except Exception:  # noqa: BLE001 — исключение в хуке блокирует ввод
            pass  # nosec B110 — событие всё равно пропускается дальше
        return 0  # низкоуровневый хук: 0 — передать событие дальше
