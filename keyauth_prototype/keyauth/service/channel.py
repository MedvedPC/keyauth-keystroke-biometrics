"""Приём сообщений канала агент–служба.

Агент присылает сообщения фиксированного формата (protocol.KeyMsg, 12 байт)
с сырыми тиками QueryPerformanceCounter. Служба проверяет формат и квоты,
переводит тики в секунды по частоте своих часов (та же системная частота QPC)
и складывает события в кольцевой буфер. Нарушения (неверный кадр, класс вне
диапазона, превышение человеческой скорости ввода, переполнение буфера) —
инциденты в журнале аудита.
"""
from __future__ import annotations

from collections import deque
from enum import Enum

from ..events import KeyEvent, RingBuffer
from ..keyclasses import KeyClass
from ..model.policy import Policy
from ..protocol.messages import MSG_SIZE, KeyMsg
from .audit import AuditKind, AuditLog

_DEFAULT_CAPACITY = 4096


class IncidentKind(str, Enum):
    BAD_FRAME = "bad_frame"            # неверный размер кадра
    BAD_MESSAGE = "bad_message"        # не разобрано (версия/класс вне диапазона)
    RATE_EXCEEDED = "rate_exceeded"    # превышение человеческой скорости ввода
    BUFFER_OVERFLOW = "buffer_overflow"


class AgentChannel:
    """Декодирование потока кадров от агента в события с учётом квот."""

    def __init__(self, policy: Policy, frequency: int, audit: AuditLog,
                 capacity: int = _DEFAULT_CAPACITY) -> None:
        if frequency <= 0:
            raise ValueError("frequency: ожидается > 0 (частота QueryPerformanceCounter)")
        self._policy = policy
        self._freq = int(frequency)
        self._audit = audit
        self._buf = RingBuffer(capacity)
        self._rate: deque[float] = deque()
        self._rate_incident = False
        self._overflow_reported = False

    def feed(self, frame: bytes) -> None:
        """Обрабатывает один кадр от агента."""
        if len(frame) > self._policy.quota_max_message_bytes or len(frame) != MSG_SIZE:
            self._incident(IncidentKind.BAD_FRAME, size=len(frame))
            return
        try:
            msg = KeyMsg.unpack(frame)
        except ValueError:
            self._incident(IncidentKind.BAD_MESSAGE)
            return
        t = msg.t_ticks / self._freq
        self._check_rate(t)
        self._buf.push(KeyEvent(KeyClass(msg.class_id), msg.is_down, t, msg.injected))
        if self._buf.overflowed and not self._overflow_reported:
            self._overflow_reported = True
            self._incident(IncidentKind.BUFFER_OVERFLOW)

    def drain(self) -> list[KeyEvent]:
        """Забирает накопленные события для модуля непрерывного контроля."""
        return self._buf.drain()

    def _check_rate(self, t: float) -> None:
        self._rate.append(t)
        while self._rate and t - self._rate[0] > 1.0:
            self._rate.popleft()
        over = len(self._rate) > self._policy.quota_max_events_per_sec
        if over and not self._rate_incident:
            self._rate_incident = True
            self._incident(IncidentKind.RATE_EXCEEDED, events_per_sec=len(self._rate))
        elif not over:
            self._rate_incident = False

    def _incident(self, kind: IncidentKind, **fields) -> None:
        self._audit.emit(AuditKind.CHANNEL_INCIDENT, incident=kind.value, **fields)
