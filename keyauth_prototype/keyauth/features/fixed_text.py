"""Признаки проверки при входе — позиционные признаки фиксированного пароля.

Для пароля длины L: удержание каждой позиции (L), интервалы DD и UD между
соседними позициями (по L-1). Итоговый вектор длины 3L-2. Идентичность клавиш
не используется — позиция определяется порядком набора, поэтому в этот путь
коды клавиш не попадают (пароль существует только в ОЗУ экрана проверки и службы).
"""
from __future__ import annotations

import numpy as np

from ..config import FeatureConfig
from .common import HoldFlag, pair_events


def feature_names(length: int) -> list[str]:
    names = [f"H{i}" for i in range(length)]
    names += [f"DD{i}_{i + 1}" for i in range(length - 1)]
    names += [f"UD{i}_{i + 1}" for i in range(length - 1)]
    return names


def extract_repetition(
    key_times: list[tuple[float, float]],
    cfg: FeatureConfig,
    expected_length: int | None = None,
) -> np.ndarray | None:
    """Вектор признаков одного повторения пароля.

    key_times — список пар (t_down, t_up) по позициям в порядке набора.
    Возвращает np.ndarray длины 3L-2 либо None при дефекте/неверной длине
    (дефектные повторения при регистрации отбрасываются).
    """
    length = len(key_times)
    if expected_length is not None and length != expected_length:
        return None
    if length == 0:
        return None

    downs = [t[0] for t in key_times]
    ups = [t[1] for t in key_times]
    holds = [u - d for d, u in key_times]

    for h in holds:
        if h <= cfg.autorepeat_hold_s or h > cfg.max_hold_s:
            return None
    for i in range(length - 1):
        if downs[i + 1] < downs[i]:   # нарушен порядок нажатий
            return None

    dd = [downs[i + 1] - downs[i] for i in range(length - 1)]
    ud = [downs[i + 1] - ups[i] for i in range(length - 1)]
    return np.asarray(holds + dd + ud, dtype=float)


def extract_from_events(events, cfg: FeatureConfig, expected_length: int | None = None):
    """Как extract_repetition, но из потока down/up.

    Для реконструированных данных (например, повторений пароля vpwjkeurkb из
    KeyRecs). Требует чистого повторения: каждая клавиша нажата и отпущена
    один раз, без дефектов.
    """
    holds = pair_events(events, cfg)
    if any(h.flag is not HoldFlag.OK for h in holds):
        return None
    key_times = [(h.t_down, h.t_up) for h in holds]
    return extract_repetition(key_times, cfg, expected_length)
