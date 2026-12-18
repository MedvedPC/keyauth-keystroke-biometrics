"""План сессий: какие задания в сессии и когда сессия доступна.

Порядок одинаков для всех участников: разминка W0 без записи — только перед
первой сессией; в каждой сессии сначала переписывание, затем пересказ;
сессии 1–2 — построение шаблона, 3–4 — проверка (роль из texts.json).
Сессии проводятся в разные дни: следующая доступна не раньше чем через
min_hours_between_sessions после завершения предыдущей.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from enum import Enum

from .config import CollectConfig
from .texts import TextSet


class SessionStatus(str, Enum):
    DONE = "done"
    IN_PROGRESS = "in_progress"
    AVAILABLE = "available"
    WAIT = "wait"          # предыдущая завершена недавно
    LOCKED = "locked"      # предыдущая не завершена


@dataclass(frozen=True)
class TaskSpec:
    session: int
    task: str
    kind: str      # copy | retell
    role: str      # template | test
    title: str


def session_tasks(texts: TextSet, n: int) -> list[TaskSpec]:
    """Задания сессии n в порядке выполнения."""
    c, r = texts.copy[n], texts.retell[n]
    return [TaskSpec(n, c.id, "copy", c.role, c.title),
            TaskSpec(n, r.id, "retell", r.role, r.title)]


def session_status(sessions: dict, n: int, cfg: CollectConfig,
                   now: _dt.datetime) -> tuple[SessionStatus, _dt.datetime | None]:
    """Состояние сессии n и, для WAIT, время, когда она станет доступна."""
    st = sessions.get(str(n))
    if st and st.get("completed"):
        return SessionStatus.DONE, None
    if st and st.get("started"):
        return SessionStatus.IN_PROGRESS, None
    if n == 1:
        return SessionStatus.AVAILABLE, None
    prev = sessions.get(str(n - 1))
    if not prev or not prev.get("completed"):
        return SessionStatus.LOCKED, None
    ready = (_dt.datetime.fromisoformat(prev["completed"])
             + _dt.timedelta(hours=cfg.min_hours_between_sessions))
    if now < ready:
        return SessionStatus.WAIT, ready
    return SessionStatus.AVAILABLE, None


def next_session(sessions: dict, cfg: CollectConfig,
                 now: _dt.datetime) -> tuple[int | None, SessionStatus | None, _dt.datetime | None]:
    """Первая незавершённая сессия: (номер, состояние, время доступности)."""
    for n in range(1, cfg.sessions_total + 1):
        status, ready = session_status(sessions, n, cfg, now)
        if status is not SessionStatus.DONE:
            return n, status, ready
    return None, None, None
