"""Общие построения для экспериментов: шаблоны и наборы оценок.

Протокол (какая сессия/задание — шаблон, какая — проверка; как формируются
«чужие») задаётся конфигурацией и применяется здесь единообразно, чтобы в
проверку не попадала информация о чужих: шаблон и калибровка строятся только по
эталонным вводам владельца.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence, Union

import numpy as np

from keyauth.config import FeatureConfig
from keyauth.events import KeyEvent
from keyauth.model.method import Method
from keyauth.model.policy import Policy
from keyauth.scoring import TemplateScorer
from keyauth.scoring.build import BuildConfig

from .. import modeling
from ..data.base import KeyUnit

STATION = "ws-exp"


def cap(cfg, pids: list) -> list:
    """Ограничение числа участников (для быстрого прогона ``--smoke``)."""
    limit = cfg.raw.get("_smoke", {}).get("participants_limit")
    return pids[:int(limit)] if limit else pids


def user_id(pid: str) -> str:
    """Синтетический SID в требуемом формате из кода участника (p001 → …-1001)."""
    num = 1000 + int("".join(ch for ch in pid if ch.isdigit()) or "0")
    return f"S-1-5-21-1111111111-2222222222-3333333333-{num}"


@dataclass
class LoginData:
    """Позиционные векторы пароля по участникам: шаблонная и проверочная сессии."""

    enroll: dict[str, np.ndarray]
    verify: dict[str, np.ndarray]
    dropped: int


def load_login(dataset, enroll_session: int, verify_session: int) -> LoginData:
    enroll: dict[str, np.ndarray] = {}
    verify: dict[str, np.ndarray] = {}
    dropped = 0
    for pid in dataset.password_participants():
        e, d1 = dataset.password_vectors_counted(pid, enroll_session)
        v, d2 = dataset.password_vectors_counted(pid, verify_session)
        dropped += d1 + d2
        if len(e) >= 5 and len(v) >= 1:
            enroll[pid] = e
            verify[pid] = v
    return LoginData(enroll, verify, dropped)


def login_scorer(vectors: np.ndarray, pid: str, cfg: BuildConfig) -> TemplateScorer:
    return TemplateScorer(modeling.build_login(user_id(pid), STATION, vectors, cfg))


#: Пауза между склеиваемыми сессиями/заданиями одного участника, с. Больше
#: max_interval_s модуля признаков, поэтому пары через границу в признаки не входят.
SESSION_GAP_S = 10.0

Sessions = Union[int, Sequence[int]]


@dataclass(frozen=True)
class FreeProtocol:
    """Протокол свободного набора: на каких сессиях/заданиях шаблон и проверка.

    KeyRecs: сессия 1 → сессия 2, задание ``transcription``. Собственный набор:
    например, сессии 1–2 → 3–4; ``verify_task = "retelling"`` даёт перекрёстный
    эксперимент «переписывание → пересказ».
    """

    enroll_sessions: tuple[int, ...]
    verify_sessions: tuple[int, ...]
    enroll_task: Optional[str]
    verify_task: Optional[str]

    @classmethod
    def from_config(cls, cfg) -> "FreeProtocol":
        p = cfg.section("protocol")

        def sessions(key_list: str, key_one: str, default: int) -> tuple[int, ...]:
            if key_list in p:
                return tuple(int(s) for s in p[key_list])
            return (int(p.get(key_one, default)),)

        return cls(sessions("enroll_sessions", "enroll_session", 1),
                   sessions("verify_sessions", "verify_session", 2),
                   p.get("enroll_task"), p.get("verify_task"))

    def describe(self) -> str:
        def s(x):
            return ",".join(str(v) for v in x)
        return (f"шаблон — сессии {s(self.enroll_sessions)} ({self.enroll_task or 'все задания'}), "
                f"проверка — сессии {s(self.verify_sessions)} ({self.verify_task or 'все задания'})")


def has_sessions(dataset, pid: str, proto: FreeProtocol) -> bool:
    """У участника есть все сессии протокола."""
    have = set(dataset.sessions(pid))
    return set(proto.enroll_sessions) <= have and set(proto.verify_sessions) <= have


def free_stream(dataset, pid: str, sessions: Sessions, unit: KeyUnit,
                task: Optional[str] = None) -> list:
    """Поток событий по одной или нескольким сессиям подряд.

    Сессии склеиваются с паузой SESSION_GAP_S после конца предыдущей, так что
    признаки не смешивают нажатия разных сессий.
    """
    if isinstance(sessions, int):
        return dataset.event_stream(pid, sessions, unit, task)
    out: list[KeyEvent] = []
    for s in sessions:
        ev = dataset.event_stream(pid, int(s), unit, task)
        if not ev:
            continue
        if out:
            shift = out[-1].t + SESSION_GAP_S - ev[0].t
            ev = [KeyEvent(e.key_class, e.is_down, e.t + shift, e.injected) for e in ev]
        out.extend(ev)
    return out


def continuous_windows(dataset, pid: str, sessions: Sessions, unit: KeyUnit,
                       size: int, step: int, cfg: FeatureConfig, task: Optional[str] = None):
    events = free_stream(dataset, pid, sessions, unit, task)
    return modeling.window_feature_dicts(events, size, step, cfg)


def build_continuous(dataset, pid: str, sessions: Sessions, unit: KeyUnit, size: int,
                     train_step: int, cfg: FeatureConfig, build_cfg: BuildConfig,
                     policy: Policy, n_train: int, task: Optional[str] = None):
    """Шаблон непрерывного режима владельца по первым n_train окнам сессий обучения."""
    windows = continuous_windows(dataset, pid, sessions, unit, size, train_step, cfg, task)
    windows = windows[:n_train]
    if len(windows) < build_cfg.min_samples:
        return None
    return modeling.build_continuous_any(user_id(pid), STATION, windows, build_cfg, policy)
