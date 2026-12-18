"""Проверка совместимости экспорта (а) с прототипом keyauth на реальных данных.

Для каждого задания события экспорта (а) прогоняются через
keyauth.features.continuous (iter_windows, extract_window) с параметрами по
умолчанию прототипа, а дефекты записи считаются по исходным событиям
записи (с флагом автоповтора). Результат — только агрегаты: число нажатий,
доля автоповтора, доли дефектов удержаний, доля класса OTHER, число окон.

Почему не через ``pair_events``: в экспорте (а) автоповтор сохраняется
отдельными нажатиями без отдельного признака (как у хука станции), и
``pair_events`` сопоставляет первое нажатие с отпусканием, а остальные
нажатия удержания остаются без пары — они попадают в «потерянные
отпускания» (на реальной записи до 30 %, хотя настоящих потерь нет).
Поэтому доли считаются по записи, где признак автоповтора есть.
"""
from __future__ import annotations

from dataclasses import dataclass

from keyauth.config import FeatureConfig
from keyauth.features.continuous import extract_window, iter_windows
from keyauth.keyclasses import KeyClass, classify_vk
from keyauth.model.policy import Policy

from ..events import RawKeyEvent
from .export_keyauth import to_keyevents
from .timeline import timeline


@dataclass
class TaskCheck:
    participant: str
    session: int
    task: str
    presses: int
    repeats: int
    autorepeat_share: float
    lost_release_share: float
    orphan_release_share: float
    other_share: float
    windows: int
    features_per_window: float


def record_stats(entry: dict, resume_gap_s: float) -> dict:
    """Счёт по исходным событиям записи (с признаком автоповтора).

    Удержание — нажатие не-автоповтор и его отпускание; нажатие без
    отпускания — потерянное отпускание, отпускание без нажатия — лишнее.
    """
    pending: list[int] = []
    presses = repeats = other = orphan = 0
    for _t, _seg, it in timeline(entry, resume_gap_s):
        if not isinstance(it, RawKeyEvent):
            continue
        if it.is_down:
            if it.repeat:
                repeats += 1
                continue
            presses += 1
            pending.append(it.vk)
            if classify_vk(it.vk) is KeyClass.OTHER:
                other += 1
            continue
        for i in range(len(pending) - 1, -1, -1):
            if pending[i] == it.vk:
                del pending[i]
                break
        else:
            orphan += 1
    return {"presses": presses, "repeats": repeats, "other": other,
            "lost": len(pending), "orphan": orphan}


def check_task(pid: str, entry: dict, keep_autorepeat: bool, resume_gap_s: float,
               feature_cfg: FeatureConfig | None = None,
               policy: Policy | None = None) -> TaskCheck:
    """Агрегаты признаков keyauth по одному заданию."""
    fc = feature_cfg or FeatureConfig()
    pol = policy or Policy()
    events = to_keyevents(entry, keep_autorepeat, resume_gap_s)
    st = record_stats(entry, resume_gap_s)
    downs = st["presses"] + st["repeats"]
    clean = max(1, st["presses"])
    wins = list(iter_windows(events, pol.window_keystrokes, pol.window_step))
    feats = [len(extract_window(w, fc)) for w in wins]
    h = entry["header"]
    return TaskCheck(pid, h["session"], h["task"], downs, st["repeats"],
                     st["repeats"] / max(1, downs), st["lost"] / clean,
                     st["orphan"] / clean, st["other"] / clean,
                     len(wins), sum(feats) / len(feats) if feats else 0.0)


def check_store(store, keep_autorepeat: bool, resume_gap_s: float) -> list[TaskCheck]:
    return [check_task(pid, entry, keep_autorepeat, resume_gap_s)
            for pid, _p, entry in store.iter_tasks()]
