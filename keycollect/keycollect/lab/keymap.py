"""Физическая клавиша по скан-коду и имена клавиш в нотации предобработки KeyRecs.

Скан-код (набор 1, как в lParam сообщений окна) и признак расширенной
клавиши определяют физическую клавишу независимо от раскладки: в ЙЦУКЕН
«ж» — это клавиша Semicolon, «б» — Comma. Имена — нотация W3C UI Events
code для US QWERTY, как в symbol_keymap.py предобработки KeyRecs, с теми же
упрощениями для сопоставимости:
- левый и правый Shift/Control/Alt/Meta не различаются (Shift, Control, Alt, Meta);
- цифры цифровой клавиатуры -> DigitN, NumpadEnter -> Enter,
  NumpadDecimal -> Period (в KeyRecs по символу их не отличить);
- прочие клавиши (F1..F12, Escape, PageUp, операции цифровой клавиатуры
  и т.п.) -> Other.
Отличие от KeyRecs: там символы национальных раскладок попадали в Other,
здесь русские буквы получают физическую позицию по скан-коду.
"""
from __future__ import annotations

OTHER = "Other"

_BASE: dict[int, str] = {
    0x02: "Digit1", 0x03: "Digit2", 0x04: "Digit3", 0x05: "Digit4", 0x06: "Digit5",
    0x07: "Digit6", 0x08: "Digit7", 0x09: "Digit8", 0x0A: "Digit9", 0x0B: "Digit0",
    0x0C: "Minus", 0x0D: "Equal", 0x0E: "Backspace", 0x0F: "Tab",
    0x10: "KeyQ", 0x11: "KeyW", 0x12: "KeyE", 0x13: "KeyR", 0x14: "KeyT", 0x15: "KeyY",
    0x16: "KeyU", 0x17: "KeyI", 0x18: "KeyO", 0x19: "KeyP", 0x1A: "BracketLeft",
    0x1B: "BracketRight", 0x1C: "Enter", 0x1D: "ControlLeft",
    0x1E: "KeyA", 0x1F: "KeyS", 0x20: "KeyD", 0x21: "KeyF", 0x22: "KeyG", 0x23: "KeyH",
    0x24: "KeyJ", 0x25: "KeyK", 0x26: "KeyL", 0x27: "Semicolon", 0x28: "Quote",
    0x29: "Backquote", 0x2A: "ShiftLeft", 0x2B: "Backslash",
    0x2C: "KeyZ", 0x2D: "KeyX", 0x2E: "KeyC", 0x2F: "KeyV", 0x30: "KeyB", 0x31: "KeyN",
    0x32: "KeyM", 0x33: "Comma", 0x34: "Period", 0x35: "Slash", 0x36: "ShiftRight",
    0x37: "NumpadMultiply", 0x38: "AltLeft", 0x39: "Space", 0x3A: "CapsLock",
    0x3B: "F1", 0x3C: "F2", 0x3D: "F3", 0x3E: "F4", 0x3F: "F5", 0x40: "F6", 0x41: "F7",
    0x42: "F8", 0x43: "F9", 0x44: "F10", 0x45: "NumLock", 0x46: "ScrollLock",
    0x47: "Numpad7", 0x48: "Numpad8", 0x49: "Numpad9", 0x4A: "NumpadSubtract",
    0x4B: "Numpad4", 0x4C: "Numpad5", 0x4D: "Numpad6", 0x4E: "NumpadAdd",
    0x4F: "Numpad1", 0x50: "Numpad2", 0x51: "Numpad3", 0x52: "Numpad0",
    0x53: "NumpadDecimal", 0x56: "IntlBackslash", 0x57: "F11", 0x58: "F12",
    0x01: "Escape",
}
_EXTENDED: dict[int, str] = {
    0x1C: "NumpadEnter", 0x1D: "ControlRight", 0x35: "NumpadDivide", 0x37: "PrintScreen",
    0x38: "AltRight", 0x47: "Home", 0x48: "ArrowUp", 0x49: "PageUp", 0x4B: "ArrowLeft",
    0x4D: "ArrowRight", 0x4F: "End", 0x50: "ArrowDown", 0x51: "PageDown", 0x52: "Insert",
    0x53: "Delete", 0x5B: "MetaLeft", 0x5C: "MetaRight", 0x5D: "ContextMenu",
}

#: Словарь имён клавиш предобработки KeyRecs (symbol_keymap.symbol_to_code)
KEYRECS_CODES = frozenset(
    [f"Key{c}" for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"] + [f"Digit{d}" for d in range(10)]
    + ["Backquote", "Minus", "Equal", "BracketLeft", "BracketRight", "Backslash",
       "Semicolon", "Quote", "Comma", "Period", "Slash", "Space", "Backspace", "Delete",
       "Enter", "Tab", "Shift", "Control", "Alt", "Meta", "CapsLock", "ArrowLeft",
       "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End", "Insert", OTHER])

_TO_KEYRECS = {
    "ShiftLeft": "Shift", "ShiftRight": "Shift", "ControlLeft": "Control",
    "ControlRight": "Control", "AltLeft": "Alt", "AltRight": "Alt",
    "MetaLeft": "Meta", "MetaRight": "Meta", "NumpadEnter": "Enter",
    "NumpadDecimal": "Period",
    **{f"Numpad{d}": f"Digit{d}" for d in range(10)},
}

#: Имена клавиш без символа для столбца key (как KeyboardEvent.key в KeyRecs)
NAMED_KEY = {
    "Space": "Space", "Backspace": "Backspace", "Delete": "Delete", "Enter": "Enter",
    "Tab": "Tab", "Shift": "Shift", "Control": "Control", "Alt": "Alt", "Meta": "Meta",
    "CapsLock": "CapsLock", "ArrowLeft": "ArrowLeft", "ArrowRight": "ArrowRight",
    "ArrowUp": "ArrowUp", "ArrowDown": "ArrowDown", "Home": "Home", "End": "End",
    "Insert": "Insert",
}


def scan_to_w3c(scan: int, extended: bool) -> str:
    """Имя физической клавиши W3C code по скан-коду; Other, если неизвестна."""
    if extended:
        return _EXTENDED.get(scan, OTHER)
    return _BASE.get(scan, OTHER)


def scan_to_keyrecs_code(scan: int, extended: bool) -> str:
    """Имя клавиши в словаре предобработки KeyRecs (столбец code)."""
    name = scan_to_w3c(scan, extended)
    name = _TO_KEYRECS.get(name, name)
    return name if name in KEYRECS_CODES else OTHER

_VK_TO_CODE: dict[int, str] = {
    **{0x41 + i: f"Key{chr(0x41 + i)}" for i in range(26)},
    **{0x30 + d: f"Digit{d}" for d in range(10)},
    **{0x60 + d: f"Digit{d}" for d in range(10)},
    0x20: "Space", 0x0D: "Enter", 0x08: "Backspace", 0x09: "Tab", 0x2E: "Delete",
    0x10: "Shift", 0xA0: "Shift", 0xA1: "Shift", 0x11: "Control", 0xA2: "Control",
    0xA3: "Control", 0x12: "Alt", 0xA4: "Alt", 0xA5: "Alt", 0x5B: "Meta", 0x5C: "Meta",
    0x14: "CapsLock", 0x25: "ArrowLeft", 0x26: "ArrowUp", 0x27: "ArrowRight",
    0x28: "ArrowDown", 0x24: "Home", 0x23: "End", 0x2D: "Insert",
    0xBA: "Semicolon", 0xBB: "Equal", 0xBC: "Comma", 0xBD: "Minus", 0xBE: "Period",
    0xBF: "Slash", 0xC0: "Backquote", 0xDB: "BracketLeft", 0xDC: "Backslash",
    0xDD: "BracketRight", 0xDE: "Quote", 0x6E: "Period",
}


def vk_to_keyrecs_code(vk: int) -> str:
    """Имя клавиши по виртуальному коду — запасной путь для записей без скан-кода
    (capture_method = tk). В ЙЦУКЕН виртуальные коды совпадают с позициями US QWERTY."""
    return _VK_TO_CODE.get(vk, OTHER)
