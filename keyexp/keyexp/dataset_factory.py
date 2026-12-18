"""Выбор набора данных по конфигурации.

Позволяет запускать один и тот же набор экспериментов на KeyRecs и на
собственном наборе keycollect без правок кода экспериментов: тип набора и путь
задаются в ``experiments.toml`` ([general] dataset, data_dir).
"""
from __future__ import annotations

from pathlib import Path

from keyauth.config import FeatureConfig

from .config import ExperimentConfig
from .data import KeyRecsDataset, KeycollectDataset


def make_dataset(cfg: ExperimentConfig):
    general = cfg.section("general")
    kind = general.get("dataset", "keyrecs")
    data_dir = Path(general["data_dir"])
    if kind == "keyrecs":
        return KeyRecsDataset(data_dir, FeatureConfig())
    if kind == "keycollect_keystrokes":
        return KeycollectDataset.from_keystrokes_csv(data_dir, general.get("tasks_csv"))
    if kind == "keycollect_keyevents":
        return KeycollectDataset.from_keyevents_dir(data_dir)
    raise ValueError(f"неизвестный набор данных: {kind!r}")
