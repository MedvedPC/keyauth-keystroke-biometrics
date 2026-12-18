"""Признаки непрерывного режима — агрегаты по окну свободного набора.

По окну считаются среднее удержание по классам клавиш и средние интервалы
DD/UD по парам классов соседних нажатий. Пары, разделённые паузой длиннее
FeatureConfig.max_interval_s, в интервалы не входят. Признаки проецируются на фиксированный
feature_order шаблона; отсутствующие размерности заполняются (например, средним
шаблона). Наружу из окна передаются только агрегаты, буфер окна затирается.
"""
from __future__ import annotations

from typing import Iterable

import numpy as np

from ..config import FeatureConfig
from ..events import KeyEvent
from .common import HoldFlag, pair_events


def extract_window(events: Iterable[KeyEvent], cfg: FeatureConfig) -> dict[str, tuple[float, int]]:
    """Признаки одного окна: имя -> (среднее в секундах, число наблюдений)."""
    holds = pair_events(events, cfg)
    sums: dict[str, float] = {}
    counts: dict[str, int] = {}

    def add(name: str, value: float) -> None:
        sums[name] = sums.get(name, 0.0) + value
        counts[name] = counts.get(name, 0) + 1

    # Удержания по классам (только достоверные).
    for h in holds:
        if h.flag is HoldFlag.OK:
            add(f"H.{h.key_class.name}", h.hold)

    # Интервалы по парам классов для соседних нажатий.
    presses = [h for h in holds if h.flag is not HoldFlag.ORPHAN_RELEASE]
    presses.sort(key=lambda h: h.t_down)
    for a, b in zip(presses, presses[1:]):
        dd = b.t_down - a.t_down
        if dd > cfg.max_interval_s:   # пауза в наборе, а не ритм — пару пропускаем
            continue
        add(f"DD.{a.key_class.name}.{b.key_class.name}", dd)
        if a.t_up is not None and a.flag is HoldFlag.OK:
            add(f"UD.{a.key_class.name}.{b.key_class.name}", b.t_down - a.t_up)

    return {name: (sums[name] / counts[name], counts[name]) for name in sums}


def vectorize(
    features: dict[str, tuple[float, int]],
    feature_order: list[str],
    impute: dict[str, float],
) -> np.ndarray:
    """Проецирует признаки окна на фиксированный порядок feature_order.

    Отсутствующие размерности берутся из impute (например, среднее шаблона);
    если значения нет и там — ставится NaN (его обрабатывает слой scoring).
    """
    vec = np.empty(len(feature_order), dtype=float)
    for i, name in enumerate(feature_order):
        if name in features:
            vec[i] = features[name][0]
        else:
            vec[i] = impute.get(name, np.nan)
    return vec


def iter_windows(events: list[KeyEvent], size: int, step: int):
    """Скользящие окна по числу нажатий (down-событий).

    Каждое окно включает хвост до следующего нажатия, чтобы захватить
    отпускание последней клавиши окна.
    """
    if size <= 0 or step <= 0:
        raise ValueError("size and step must be positive")
    downs_idx = [i for i, e in enumerate(events) if e.is_down]
    n = len(downs_idx)
    start = 0
    while start + size <= n:
        i0 = downs_idx[start]
        end = downs_idx[start + size] if start + size < n else len(events)
        yield events[i0:end]
        start += step
