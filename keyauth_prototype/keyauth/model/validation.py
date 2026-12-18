"""Общие проверки входных данных для структур, приходящих извне
(политика и шаблон читаются из подписанного артефакта или кэша)."""
from __future__ import annotations

import math
from numbers import Real


def require(condition: bool, message: str) -> None:
    """Бросает ValueError с сообщением, если условие не выполнено."""
    if not condition:
        raise ValueError(message)


def is_int(value: object) -> bool:
    """Целое число, но не bool (bool в Python — подкласс int)."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_real(value: object) -> bool:
    """Конечное вещественное число, но не bool."""
    return isinstance(value, Real) and not isinstance(value, bool) and math.isfinite(value)


def require_int(name: str, value: object, minimum: int) -> None:
    require(is_int(value) and value >= minimum, f"{name}: ожидается целое >= {minimum}")


def require_real(name: str, value: object, low: float, high: float,
                 low_inclusive: bool = True, high_inclusive: bool = True) -> None:
    require(is_real(value), f"{name}: ожидается конечное число")
    ok_low = value >= low if low_inclusive else value > low
    ok_high = value <= high if high_inclusive else value < high
    lo = "[" if low_inclusive else "("
    hi = "]" if high_inclusive else ")"
    require(ok_low and ok_high, f"{name}: ожидается значение в {lo}{low}, {high}{hi}")
