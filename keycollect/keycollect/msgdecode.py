"""Разбор клавиатурных сообщений окна Windows (платформонезависимая часть).

Оконная процедура (keycollect.platform_.windows.capture) передаёт сюда номер
сообщения, wParam, lParam и отметку QPC; здесь — только разбор битов, чтобы
логику можно было проверить тестами на любой ОС.

Поля lParam сообщений WM_KEYDOWN/WM_KEYUP/WM_SYSKEYDOWN/WM_SYSKEYUP:
биты 0..15 — счётчик повторов, 16..23 — скан-код, 24 — расширенная клавиша,
29 — Alt нажат, 30 — предыдущее состояние клавиши (1 у нажатия — автоповтор),
31 — переход (1 — отпускание).
"""
from __future__ import annotations

from .events import CharEvent, RawKeyEvent

WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_CHAR = 0x0102
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105
WM_SYSCHAR = 0x0106
WM_INPUTLANGCHANGE = 0x0051

KEY_DOWN_MESSAGES = frozenset({WM_KEYDOWN, WM_SYSKEYDOWN})
KEY_UP_MESSAGES = frozenset({WM_KEYUP, WM_SYSKEYUP})
CHAR_MESSAGES = frozenset({WM_CHAR, WM_SYSCHAR})


def decode_key_message(msg: int, wparam: int, lparam: int,
                       t_ticks: int) -> RawKeyEvent | CharEvent | None:
    """Преобразует клавиатурное сообщение окна в событие записи.

    Args:
        msg: номер сообщения Windows.
        wparam: виртуальный код клавиши (для WM_*KEY*) или символ (WM_CHAR).
        lparam: битовые поля сообщения.
        t_ticks: отметка QueryPerformanceCounter, взятая в оконной процедуре.

    Returns:
        RawKeyEvent, CharEvent или None для прочих сообщений.
    """
    lp = int(lparam) & 0xFFFFFFFF
    if msg in KEY_DOWN_MESSAGES or msg in KEY_UP_MESSAGES:
        is_down = msg in KEY_DOWN_MESSAGES
        return RawKeyEvent(
            is_down=is_down,
            vk=int(wparam) & 0xFF,
            scan=(lp >> 16) & 0xFF,
            extended=bool((lp >> 24) & 1),
            repeat=is_down and bool((lp >> 30) & 1),
            t_ticks=int(t_ticks),
        )
    if msg in CHAR_MESSAGES:
        return CharEvent(codepoint=int(wparam) & 0xFFFF, t_ticks=int(t_ticks))
    return None


def make_lparam(scan: int, extended: bool = False, previous: bool = False,
                release: bool = False, repeat_count: int = 1) -> int:
    """Собирает lParam клавиатурного сообщения (для тестов и самопроверки)."""
    return ((repeat_count & 0xFFFF) | ((scan & 0xFF) << 16) | (int(extended) << 24)
            | (int(previous) << 30) | (int(release) << 31))
