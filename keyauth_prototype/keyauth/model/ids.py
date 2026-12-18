"""Идентификаторы пользователей и станций.

Пользователь идентифицируется SID учётной записи Windows в строковой форме
(S-1-5-21-…): в отличие от имени учётной записи, SID не меняется при
переименовании, поэтому шаблон не теряет привязку (решение от 10.10.2026).
Станция — короткое имя, совпадающее с CN её сертификата TLS; допустимы
латинские буквы, цифры, точка, дефис и подчёркивание.

Идентификаторы приходят извне (запросы станций, формы панели, артефакты),
поэтому проверяются по строгому формату.
"""
from __future__ import annotations

import re

from .validation import require

# S-1-<authority>-<subauthority>... ; до 15 подавторитетов (SID_MAX_SUB_AUTHORITIES).
_SID_RE = re.compile(r"^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$")
_STATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def is_sid(value: object) -> bool:
    """Строка в формате строкового SID Windows."""
    return isinstance(value, str) and _SID_RE.fullmatch(value) is not None


def is_station_id(value: object) -> bool:
    """Допустимый идентификатор станции (он же CN сертификата станции)."""
    return isinstance(value, str) and _STATION_RE.fullmatch(value) is not None


def require_sid(name: str, value: object) -> None:
    require(is_sid(value), f"{name}: ожидается SID учётной записи (S-1-…)")


def require_station_id(name: str, value: object) -> None:
    require(is_station_id(value),
            f"{name}: ожидается идентификатор станции (латиница, цифры, . _ -, до 64 символов)")
