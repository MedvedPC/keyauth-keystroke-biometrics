"""Отображение символов браузерного свойства KeyboardEvent.key в физические клавиши.

Датасет KeyRecs хранит не физические клавиши, а напечатанные символы (значение
``key`` из браузера): ``W`` и ``w`` различаются, у участников с национальными
раскладками встречаются символы вроде ``ç`` или ``«``. Для признаков по классам
клавиш (рука × ряд) нужна позиция клавиши на клавиатуре, поэтому символ
приводится к имени физической клавиши в нотации W3C UI Events ``code``
(``KeyA``, ``Digit1``, ``Space``...) для раскладки US QWERTY.

Допущение: символы национальных раскладок, «мёртвые» клавиши и
нераспознанные значения относятся к ``Other``. Левый и правый Shift в данных
не различаются, поэтому используется общее имя ``Shift``.
"""

import string

OTHER = "Other"

# Непечатаемые клавиши, имена которых совпадают с физической клавишей.
_NAMED_KEYS = {
    "Space": "Space",
    "Backspace": "Backspace",
    "Delete": "Delete",
    "Enter": "Enter",
    "Tab": "Tab",
    "Shift": "Shift",
    "Control": "Control",
    "Alt": "Alt",
    "AltGraph": "Alt",
    "Meta": "Meta",
    "OS": "Meta",
    "CapsLock": "CapsLock",
    "ArrowLeft": "ArrowLeft",
    "ArrowRight": "ArrowRight",
    "ArrowUp": "ArrowUp",
    "ArrowDown": "ArrowDown",
    "Home": "Home",
    "End": "End",
    "Insert": "Insert",
}

# Знаки препинания US QWERTY: символ без Shift и с Shift -> физическая клавиша.
_PUNCTUATION = {
    "`": "Backquote", "~": "Backquote",
    "-": "Minus", "_": "Minus",
    "=": "Equal", "+": "Equal",
    "[": "BracketLeft", "{": "BracketLeft",
    "]": "BracketRight", "}": "BracketRight",
    "\\": "Backslash", "|": "Backslash",
    ";": "Semicolon", ":": "Semicolon",
    "'": "Quote", '"': "Quote",
    ",": "Comma", "<": "Comma",
    ".": "Period", ">": "Period",
    "/": "Slash", "?": "Slash",
}

# Символы верхнего ряда, набираемые с Shift, -> клавиша цифры.
_SHIFTED_DIGITS = {
    "!": "Digit1", "@": "Digit2", "#": "Digit3", "$": "Digit4", "%": "Digit5",
    "^": "Digit6", "&": "Digit7", "*": "Digit8", "(": "Digit9", ")": "Digit0",
}


def symbol_to_code(symbol: str) -> str:
    """Возвращает имя физической клавиши для значения KeyboardEvent.key.

    Args:
        symbol: значение ``key`` из датасета (символ или имя клавиши).

    Returns:
        Имя физической клавиши в нотации W3C ``code`` либо ``Other``.
    """
    if not isinstance(symbol, str) or symbol == "":
        return OTHER
    if symbol in _NAMED_KEYS:
        return _NAMED_KEYS[symbol]
    if len(symbol) != 1:
        # F-клавиши, мультимедийные клавиши, Dead, Unidentified и т.п.
        return OTHER
    if symbol in string.ascii_letters:
        return "Key" + symbol.upper()
    if symbol in string.digits:
        return "Digit" + symbol
    if symbol in _PUNCTUATION:
        return _PUNCTUATION[symbol]
    if symbol in _SHIFTED_DIGITS:
        return _SHIFTED_DIGITS[symbol]
    # Символы национальных раскладок: позиция на клавиатуре неизвестна.
    return OTHER
