"""Оценка ковариации со сжатием Ледуа–Вольфа для расстояния Махаланобиса.

При регистрации число эталонных вводов (например, 12) меньше размерности
вектора признаков (для пароля из 10 символов — 28), и выборочная ковариация
вырождена. Сжатие к масштабированной единичной матрице
    Σ* = (1 − δ)·S + δ·μ·I,   μ = tr(S)/p,
с коэффициентом δ по формуле Ледуа–Вольфа делает оценку невырожденной.
Оценка выполняется на стандартизованных признаках (каждый признак делится на
своё стандартное отклонение), затем обратная матрица переводится в исходные
единицы, чтобы на станции расстояние считалось без лишних преобразований.
Реализация на numpy совпадает с sklearn.covariance.LedoitWolf (проверено тестом).
"""
from __future__ import annotations

import numpy as np


def ledoit_wolf_shrinkage(z: np.ndarray) -> float:
    """Коэффициент сжатия δ ∈ [0, 1] для центрированной выборки z (n × p)."""
    n, p = z.shape
    z2 = z ** 2
    emp_cov_trace = z2.sum(axis=0) / n
    mu = emp_cov_trace.sum() / p
    beta_ = float(np.sum(z2.T @ z2))
    delta_ = float(np.sum((z.T @ z) ** 2)) / n ** 2
    beta = (beta_ / n - delta_) / (p * n)
    delta = (delta_ - 2.0 * mu * emp_cov_trace.sum() + p * mu ** 2) / p
    beta = min(beta, delta)
    return 0.0 if beta == 0 else beta / delta


def shrunk_precision(x: np.ndarray, mean: np.ndarray, std: np.ndarray,
                     ridge: float) -> np.ndarray:
    """Обратная ковариация (p × p) в исходных единицах признаков.

    x — эталонные векторы (n × p), mean/std — параметры шаблона,
    ridge — малая добавка к диагонали для гарантии обратимости.
    """
    z = (x - mean) / std
    z = z - z.mean(axis=0)          # повторное центрирование (mean может быть внешним)
    n, p = z.shape
    emp_cov = z.T @ z / n
    delta = ledoit_wolf_shrinkage(z)
    mu = np.trace(emp_cov) / p
    cov_z = (1.0 - delta) * emp_cov + delta * mu * np.eye(p) + ridge * np.eye(p)
    prec_z = np.linalg.inv(cov_z)
    prec = prec_z / np.outer(std, std)  # D⁻¹·P_z·D⁻¹, D = diag(std)
    return (prec + prec.T) / 2.0        # устраняем асимметрию от округления
