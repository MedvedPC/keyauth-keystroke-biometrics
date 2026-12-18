"""Метрики расстояния от вектора признаков до шаблона.

Для вектора x и шаблона с центром m (p признаков):
- масштабированное манхэттенское  d = Σ_j |x_j − m_j| / a_j,
  a_j — среднее абсолютное отклонение признака j в эталонных вводах;
- евклидово                       d = ‖x − m‖₂ (в секундах);
- Махаланобиса                    d = √((x − m)ᵀ·P·(x − m)),
  P — обратная ковариация со сжатием (keyauth.scoring.covariance);
- one-class SVM                   d = D(z) = 1 − g(z)/Σα, z = (x − m)/s
  (keyauth.scoring.ocsvm).

Расстояния «сырые», в собственных единицах метода; к общей шкале их приводит
калибровка (keyauth.scoring.decision). Функции работают с пакетом векторов
(n × p), что ускоряет эксперименты главы 3.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

import numpy as np

from ..model.method import Method
from ..model.template import Template
from .ocsvm import OcsvmEvaluator


@dataclass(frozen=True)
class ModelParams:
    """Параметры метрик в виде массивов numpy (без метаданных шаблона)."""

    mean: np.ndarray
    std: np.ndarray
    mad: np.ndarray
    precision: Optional[np.ndarray] = None
    ocsvm: Optional[dict] = None

    @classmethod
    def from_template(cls, t: Template) -> "ModelParams":
        return cls(
            mean=np.asarray(t.feature_mean, dtype=float),
            std=np.asarray(t.feature_std, dtype=float),
            mad=np.asarray(t.feature_mad, dtype=float),
            precision=None if t.precision is None else np.asarray(t.precision, dtype=float),
            ocsvm=t.ocsvm,
        )


def raw_distances(params: ModelParams, x: np.ndarray, method: Method) -> np.ndarray:
    """Расстояния от каждой строки x (n × p) до шаблона по выбранному методу."""
    diff = x - params.mean
    if method is Method.MANHATTAN_SCALED:
        return np.abs(diff / params.mad).sum(axis=1)
    if method is Method.EUCLIDEAN:
        return np.sqrt((diff ** 2).sum(axis=1))
    if method is Method.MAHALANOBIS:
        if params.precision is None:
            raise ValueError("в шаблоне нет параметров для расстояния Махаланобиса")
        q = np.einsum("ij,jk,ik->i", diff, params.precision, diff)
        return np.sqrt(np.maximum(q, 0.0))
    if method is Method.OCSVM:
        if params.ocsvm is None:
            raise ValueError("в шаблоне нет параметров one-class SVM")
        return OcsvmEvaluator(params.ocsvm).dissimilarity(diff / params.std)
    raise ValueError(f"неизвестный метод: {method!r}")


def as_matrix(x: np.ndarray, p: int) -> np.ndarray:
    """Приводит вектор или пакет векторов к матрице n × p и проверяет значения."""
    arr = np.asarray(x, dtype=float)
    if arr.ndim == 1:
        arr = arr[None, :]
    if arr.ndim != 2 or arr.shape[1] != p:
        raise ValueError(f"ожидается вектор длины {p} или матрица n x {p}")
    if not np.all(np.isfinite(arr)):
        raise ValueError("вектор признаков содержит NaN или бесконечность")
    return arr
