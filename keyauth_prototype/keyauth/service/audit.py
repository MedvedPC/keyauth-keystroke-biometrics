"""Журнал аудита станции.

Регистрируются события безопасности (п. 3.4.6 ТЗ). В полях события не должно
быть кодов клавиш и набранного текста — только классы, оценки и исходы
(приватность ввода, слой 4). Пользователь указывается полем sid (SID учётной
записи). События передаются на сервер через исходящую очередь
(keyauth.service.outbox). Абстрактный AuditLog позволяет на станции писать
в файл и передавать события на сервер; InMemoryAuditLog — для тестов.
"""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum


class AuditKind(str, Enum):
    LOGIN_SUCCESS = "login_success"
    LOGIN_RITM_FAIL = "login_ritm_fail"
    LOGIN_REPLAY = "login_replay"
    LOGIN_DEFECT = "login_defect"
    ACCOUNT_LOCKED = "account_locked"
    TEMPLATE_MISMATCH = "template_mismatch"
    REREGISTRATION_REQUIRED = "reregistration_required"
    CONTINUOUS_BLOCK = "continuous_block"
    CONTINUOUS_REPLAY = "continuous_replay"
    DESKTOP_LEFT = "desktop_left"
    AGENT_EXIT = "agent_exit"
    CHANNEL_INCIDENT = "channel_incident"
    CACHE_INTEGRITY = "cache_integrity"
    STATION_LOCKED = "station_locked"
    SESSION_LOGOFF = "session_logoff"
    REVERIFY_PASSED = "reverify_passed"
    # --- инкремент 4: связь с сервером, отказы, обновления ---
    ACCOUNT_MISMATCH = "account_mismatch"       # пароль верен, но SID не владельца сеанса
    SERVER_UNAVAILABLE = "server_unavailable"   # сервер недоступен (переход в это состояние)
    FAIL_CLOSED = "fail_closed"                 # закрытый отказ: проверка невозможна
    FAIL_OPEN = "fail_open"                     # открытый отказ: вход только по паролю
    POLICY_UPDATED = "policy_updated"
    TEMPLATE_UPDATED = "template_updated"
    UPDATE_REJECTED = "update_rejected"         # артефакт с сервера не прошёл проверку
    ENROLLMENT_SENT = "enrollment_sent"
    TRAINING_COMPLETE = "training_complete"     # набрано окон для шаблона непрерывного режима
    OUTBOX_OVERFLOW = "outbox_overflow"         # переполнение очереди событий для сервера


# Ключи полей, которые нельзя записывать ни при каких обстоятельствах.
FORBIDDEN_FIELDS = frozenset({"password", "text", "keys", "vk", "vkcode", "keystrokes"})
_FORBIDDEN_FIELDS = FORBIDDEN_FIELDS


def check_audit_fields(fields: dict) -> None:
    """ValueError, если в полях события есть запрещённые ключи (коды клавиш,
    текст, пароль). Используется службой станции и сервером."""
    bad = FORBIDDEN_FIELDS & {str(k).lower() for k in fields}
    if bad:
        raise ValueError(f"в событие аудита попали запрещённые поля: {sorted(bad)}")


@dataclass(frozen=True)
class AuditEvent:
    kind: AuditKind
    at: float = field(default_factory=time.time)
    fields: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        check_audit_fields(self.fields)


class AuditLog(ABC):
    @abstractmethod
    def record(self, event: AuditEvent) -> None: ...

    def emit(self, kind: AuditKind, **fields) -> AuditEvent:
        """Удобная обёртка: создаёт и записывает событие."""
        event = AuditEvent(kind=kind, fields=fields)
        self.record(event)
        return event


class InMemoryAuditLog(AuditLog):
    """Журнал в памяти (тесты и автономный запуск)."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)

    def kinds(self) -> list[AuditKind]:
        return [e.kind for e in self.events]

    def count(self, kind: AuditKind) -> int:
        return sum(1 for e in self.events if e.kind is kind)
