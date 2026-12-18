"""Хук клавиатуры: отсечение автоповтора (находка 13.12.2026).

Проверяется обработчик без установки хука: экземпляр создаётся в обход
``__init__`` (он требует Windows), вместо ``kernel32`` подставляется счётчик
QueryPerformanceCounter. Структура события — обычная ctypes-структура,
поэтому тест работает и вне Windows.
"""
import ctypes

from keyauth.events import KeyEvent
from keyauth.keyclasses import KeyClass
from keyauth.platform_.windows.hook import (WM_KEYDOWN, WM_KEYUP, _KBDLLHOOKSTRUCT,
                                            WindowsKeyboardHook)


class _Counter:
    """Подмена kernel32.QueryPerformanceCounter: растёт на 1 мс за вызов."""

    def __init__(self) -> None:
        self.value = 0

    def QueryPerformanceCounter(self, ptr) -> int:
        self.value += 10_000
        ptr._obj.value = self.value
        return 1


def make_hook() -> tuple[WindowsKeyboardHook, list[KeyEvent]]:
    events: list[KeyEvent] = []
    hook = object.__new__(WindowsKeyboardHook)
    hook._cb = events.append
    hook._k32 = _Counter()
    hook._user32 = None
    hook._pressed = set()
    return hook, events


def send(hook: WindowsKeyboardHook, message: int, vk: int, flags: int = 0) -> None:
    info = _KBDLLHOOKSTRUCT(vkCode=vk, scanCode=0x1E, flags=flags, time=0,
                            dwExtraInfo=None)
    hook._dispatch(0, message, ctypes.cast(ctypes.pointer(info),
                                          ctypes.POINTER(_KBDLLHOOKSTRUCT)))


def test_autorepeat_is_not_forwarded():
    hook, events = make_hook()
    send(hook, WM_KEYDOWN, 0x20)                     # пробел нажат
    for _ in range(5):
        send(hook, WM_KEYDOWN, 0x20)                 # автоповтор удержания
    send(hook, WM_KEYUP, 0x20)
    assert [(e.is_down, e.key_class) for e in events] == [
        (True, KeyClass.SPACE), (False, KeyClass.SPACE)]
    assert hook._pressed == set()


def test_repeated_typing_is_forwarded():
    hook, events = make_hook()
    for _ in range(3):                               # три отдельных нажатия
        send(hook, WM_KEYDOWN, 0x41)
        send(hook, WM_KEYUP, 0x41)
    assert len(events) == 6


def test_modifiers_are_tracked_by_vk():
    hook, events = make_hook()
    send(hook, WM_KEYDOWN, 0xA0)                     # левый Shift
    send(hook, WM_KEYDOWN, 0xA1)                     # правый Shift — не повтор
    send(hook, WM_KEYDOWN, 0xA0)                     # повтор левого — отсечён
    send(hook, WM_KEYUP, 0xA0)
    send(hook, WM_KEYDOWN, 0xA0)                     # после отпускания — можно
    assert [e.is_down for e in events] == [True, True, False, True]


def test_injected_flag_is_kept():
    hook, events = make_hook()
    send(hook, WM_KEYDOWN, 0x41, flags=0x10)
    assert events and events[0].injected is True
