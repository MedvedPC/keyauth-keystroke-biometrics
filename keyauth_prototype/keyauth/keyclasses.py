"""Слой приватности 1: отображение клавиши в класс.

~12 классов: зона руки × ряд букв, пробел, Backspace/Delete, модификаторы,
Enter, цифры (отдельный класс по решению от 19.09.2026), прочее. На рабочей
станции отображение выполняется прямо в обработчике хука; дальше код клавиши
не хранится и не передаётся (см. protocol.messages, events.KeyEvent).
"""
from __future__ import annotations

from enum import IntEnum


class KeyClass(IntEnum):
    LEFT_TOP = 0          # Q W E R T
    RIGHT_TOP = 1         # Y U I O P
    LEFT_HOME = 2         # A S D F G
    RIGHT_HOME = 3        # H J K L
    LEFT_BOTTOM = 4       # Z X C V B
    RIGHT_BOTTOM = 5      # N M
    SPACE = 6
    BACKSPACE_DELETE = 7
    MODIFIER = 8          # Shift / Ctrl / Alt / Win / CapsLock
    ENTER = 9
    DIGIT = 10            # цифровой ряд и цифровая клавиатура
    OTHER = 11            # пунктуация, функциональные, стрелки и т.п.


CLASS_COUNT = len(KeyClass)

# Буквенные зоны физической раскладки US QWERTY.
_LETTER_ZONES = {
    KeyClass.LEFT_TOP: "QWERT",
    KeyClass.RIGHT_TOP: "YUIOP",
    KeyClass.LEFT_HOME: "ASDFG",
    KeyClass.RIGHT_HOME: "HJKL",
    KeyClass.LEFT_BOTTOM: "ZXCVB",
    KeyClass.RIGHT_BOTTOM: "NM",
}


def _build_vk_table() -> dict[int, KeyClass]:
    t: dict[int, KeyClass] = {}
    for kc, letters in _LETTER_ZONES.items():
        for ch in letters:
            t[ord(ch)] = kc                     # VK буквы = ASCII заглавной (US QWERTY)
    for vk in range(ord("0"), ord("9") + 1):    # цифровой ряд
        t[vk] = KeyClass.DIGIT
    for vk in range(0x60, 0x6A):                # VK_NUMPAD0..VK_NUMPAD9
        t[vk] = KeyClass.DIGIT
    t[0x20] = KeyClass.SPACE                    # VK_SPACE
    t[0x08] = KeyClass.BACKSPACE_DELETE         # VK_BACK
    t[0x2E] = KeyClass.BACKSPACE_DELETE         # VK_DELETE
    t[0x0D] = KeyClass.ENTER                    # VK_RETURN (и Enter на цифровой клавиатуре)
    for vk in (
        0x10, 0x11, 0x12,                       # Shift / Ctrl / Alt (обобщённые)
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,     # L/R Shift, L/R Ctrl, L/R Alt
        0x5B, 0x5C,                             # L/R Win
        0x14,                                   # CapsLock
    ):
        t[vk] = KeyClass.MODIFIER
    # OEM-клавиши русской раскладки (решение 28.10.2026): класс определяется
    # физическим положением клавиши, а не символом, поэтому на одной и той же
    # клавише ЙЦУКЕН и US QWERTY получается один класс.
    t[0xBA] = KeyClass.RIGHT_HOME    # ;  → ж
    t[0xBC] = KeyClass.RIGHT_BOTTOM  # ,  → б
    t[0xBE] = KeyClass.RIGHT_BOTTOM  # .  → ю
    t[0xC0] = KeyClass.LEFT_TOP      # `  → ё
    t[0xDB] = KeyClass.RIGHT_TOP     # [  → х
    t[0xDD] = KeyClass.RIGHT_TOP     # ]  → ъ
    t[0xDE] = KeyClass.RIGHT_HOME    # '  → э
    return t


_VK_TABLE = _build_vk_table()


def classify_vk(vk: int) -> KeyClass:
    """Класс по виртуальному коду клавиши Windows (из KBDLLHOOKSTRUCT.vkCode)."""
    return _VK_TABLE.get(vk, KeyClass.OTHER)


def char_to_vk(ch: str) -> int | None:
    """VK для ASCII-символа (буквы/цифры/пробел/Enter/Backspace).

    Нужен для тестов и обработки текстовых данных; не используется на станции.
    """
    if len(ch) != 1:
        return None
    o = ord(ch.upper())
    if ord("A") <= o <= ord("Z") or ord("0") <= o <= ord("9"):
        return o
    if ch == " ":
        return 0x20
    if ch in ("\r", "\n"):
        return 0x0D
    if ch == "\b":
        return 0x08
    return None


def classify_char(ch: str) -> KeyClass:
    """Класс по символу (для тестов и обработки открытых наборов)."""
    vk = char_to_vk(ch)
    return classify_vk(vk) if vk is not None else KeyClass.OTHER
