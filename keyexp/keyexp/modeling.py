"""Построение шаблонов и оценка — тонкие обёртки над кодом прототипа keyauth.

Эксперименты главы 3 вызывают функции реального прототипа (построение шаблона,
калибровка, метрики, шкала оценок, детекторы повтора), а не их копии, чтобы
числа относились к рабочему коду. Здесь собраны только адаптеры:

* :func:`window_feature_dicts` — признаки окон свободного набора
  (``keyauth.features.continuous.extract_window`` на скользящих окнах);
* :func:`build_continuous_any` — построение шаблона непрерывного режима теми же
  функциями, что и ``keyauth.scoring.build``, но без проверки имён признаков по
  классам клавиш: это нужно для пути «коды клавиш», где имена признаков содержат
  физические клавиши (``H.KeyW``…). Для пути «классы» результат совпадает с
  официальным ``build_continuous_template`` (закреплено тестом);
* :func:`build_login` — шаблон входа (позиционные признаки пароля);
* :func:`window_matrix` — матрица векторов окон для оценки (с импутацией средним
  шаблона, как на станции).
"""
from __future__ import annotations

from typing import Mapping, Optional, Sequence

import numpy as np

from keyauth.config import FeatureConfig
from keyauth.events import KeyEvent
from keyauth.features import continuous
from keyauth.model.policy import Policy
from keyauth.model.template import Template
from keyauth.scoring import TemplateScorer, build_login_template
from keyauth.scoring.build import (BuildConfig, calibrate, fit_params, overlap_radius,
                                   select_window_features)

WindowFeatures = dict[str, tuple[float, int]]


def window_feature_dicts(events: Sequence[KeyEvent], size: int, step: int,
                         cfg: FeatureConfig) -> list[WindowFeatures]:
    """Признаки окон свободного набора в порядке следования (как период обучения)."""
    return [continuous.extract_window(w, cfg)
            for w in continuous.iter_windows(list(events), size, step)]


def build_continuous_any(user_id: str, station_id: str,
                         windows: Sequence[WindowFeatures], cfg: BuildConfig,
                         policy: Policy, version: int = 1) -> Template:
    """Шаблон непрерывного режима для произвольных имён признаков (классы или коды).

    Повторяет ``keyauth.scoring.build.build_continuous_template`` публичными
    функциями прототипа, но без проверки имён признаков по классам клавиш.
    Для признаков по классам даёт тот же результат, что официальная функция.
    """
    if len(windows) < cfg.min_samples:
        raise ValueError(f"нужно не менее {cfg.min_samples} окон")
    order = select_window_features(windows, cfg)
    if not order:
        raise ValueError("ни один признак не набрал требуемой доли окон")
    x = np.full((len(windows), len(order)), np.nan)
    for i, w in enumerate(windows):
        for j, name in enumerate(order):
            if name in w:
                x[i, j] = float(w[name][0])
    col_mean = np.nanmean(x, axis=0)
    x = np.where(np.isnan(x), col_mean, x)
    radius = overlap_radius(policy)
    if len(windows) - (2 * radius + 1) < cfg.min_samples - 1:
        raise ValueError("слишком мало окон для калибровки с учётом перекрытия")
    params = fit_params(x, cfg)
    tmpl = Template(
        user_id=user_id, station_id=station_id, mode="continuous", version=version,
        feature_order=list(order),
        feature_mean=params.mean.tolist(), feature_std=params.std.tolist(),
        feature_mad=params.mad.tolist(),
        precision=None if params.precision is None else params.precision.tolist(),
        ocsvm=params.ocsvm,
        calibration=calibrate(x, cfg, radius), build_params=cfg.to_dict(),
    )
    tmpl.validate()
    return tmpl


def build_login(user_id: str, station_id: str, vectors: np.ndarray,
                cfg: BuildConfig, version: int = 1) -> Template:
    """Шаблон входа по позиционным векторам эталонных вводов пароля."""
    return build_login_template(user_id, station_id, vectors, cfg, version)


def window_matrix(windows: Sequence[WindowFeatures], template: Template) -> np.ndarray:
    """Матрица векторов окон в порядке признаков шаблона (импутация средним шаблона)."""
    order = list(template.feature_order)
    impute = dict(zip(template.feature_order, template.feature_mean))
    if not windows:
        return np.empty((0, len(order)))
    return np.vstack([continuous.vectorize(dict(w), order, impute) for w in windows])


def scorer(template: Template) -> TemplateScorer:
    """Оценщик по шаблону (обёртка для единообразия импорта)."""
    return TemplateScorer(template)
