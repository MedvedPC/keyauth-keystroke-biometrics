"""Коды участников (псевдонимизация).

Участник получает от экспериментатора код вида «P07-3»: номер и контрольную
цифру по алгоритму Луна. Контрольная цифра ловит опечатки при вводе кода.
Связь «код — ФИО» в программе не хранится: она есть только на бумажном бланке
согласия у экспериментатора.
"""
from __future__ import annotations

import re

_CODE_RE = re.compile(r"^P(\d{2})-(\d)$")
_ID_RE = re.compile(r"^P\d{2}$")
MAX_NUMBER = 99


def luhn_digit(number: str) -> int:
    """Контрольная цифра Луна для строки цифр."""
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (10 - total % 10) % 10


def make_code(number: int) -> str:
    """Код участника с контрольной цифрой: make_code(7) -> 'P07-3'."""
    if isinstance(number, bool) or not isinstance(number, int) or not 1 <= number <= MAX_NUMBER:
        raise ValueError("номер участника: ожидается 1..99")
    digits = f"{number:02d}"
    return f"P{digits}-{luhn_digit(digits)}"


def parse_code(text: str) -> str:
    """Проверяет введённый код и возвращает идентификатор участника ('P07').

    Raises:
        ValueError: при неверном формате или контрольной цифре.
    """
    if not isinstance(text, str):
        raise ValueError("код участника: ожидается строка")
    norm = text.strip().upper().replace("Р", "P")   # кириллическая «Р» вместо латинской
    m = _CODE_RE.match(norm)
    if not m:
        raise ValueError("код участника: ожидается вид P07-3")
    digits, check = m.group(1), int(m.group(2))
    if digits == "00" or luhn_digit(digits) != check:
        raise ValueError("код участника: неверная контрольная цифра")
    return f"P{digits}"


def is_participant_id(text: object) -> bool:
    """Проверяет формат идентификатора участника без контрольной цифры ('P07')."""
    return isinstance(text, str) and bool(_ID_RE.match(text)) and text != "P00"


def participant_id(text: object) -> str:
    """Идентификатор участника из кода или из самого идентификатора.

    ``P07-3`` → ``P07`` (контрольная цифра проверяется), ``P07`` → ``P07``.
    Экспериментатору не нужно помнить, где код, а где идентификатор: команды
    ``python -m keycollect.lab`` принимают оба вида.

    Raises:
        ValueError: неверный формат или контрольная цифра кода.
    """
    if not isinstance(text, str):
        raise ValueError("код участника: ожидается строка")
    norm = text.strip().upper().replace("Р", "P")   # кириллическая «Р» вместо латинской
    if is_participant_id(norm):
        return norm
    return parse_code(norm)
