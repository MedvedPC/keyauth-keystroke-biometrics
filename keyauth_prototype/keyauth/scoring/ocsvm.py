"""Одноклассовый SVM (ядро RBF): обучение на сервере и оценка на станции.

Обучение выполняет scikit-learn (только на сервере). В шаблон сохраняются
числовые параметры модели — опорные векторы, двойственные коэффициенты,
параметр ядра γ и смещение ρ — а не объект pickle: десериализация pickle
из внешнего источника позволяет выполнить произвольный код. Станция считает
решающую функцию сама, на numpy:
    g(z) = Σ_i α_i · exp(−γ·‖z − sv_i‖²),
где z — стандартизованный вектор признаков. Мера несходства с шаблоном
    D(z) = 1 − g(z) / Σ_i α_i ∈ [0, 1]
— единица минус взвешенное среднее сходство с опорными векторами. Деление на
Σα (в libsvm Σα = ν·n) делает шкалу независимой от числа обучающих векторов;
без него модели скользящего контроля (n − 1 векторов) и итоговая модель
(n векторов) давали бы сдвинутые друг относительно друга значения и калибровка
была бы смещена. В центре шаблона D не обращается в ноль, поэтому для
критерия повтора эта мера не применяется (см. Policy.replay_method).
"""
from __future__ import annotations

import numpy as np


def fit_ocsvm(z: np.ndarray, nu: float, gamma: float | None) -> dict:
    """Обучает one-class SVM на стандартизованных векторах z (n × p).

    gamma=None — эвристика 1/p (для стандартизованных данных совпадает
    с режимом gamma="scale" scikit-learn с точностью до дисперсии выборки).
    """
    try:
        from sklearn.svm import OneClassSVM
    except ImportError as exc:  # pragma: no cover - зависит от окружения
        raise ImportError("Для построения one-class SVM нужен scikit-learn "
                          "(pip install keyauth[ml]); на станции он не требуется") from exc
    p = z.shape[1]
    g = float(gamma) if gamma is not None else 1.0 / p
    model = OneClassSVM(kernel="rbf", nu=nu, gamma=g)
    model.fit(z)
    return {
        "gamma": g,
        "nu": float(nu),
        "offset": float(model.offset_[0]),
        "support_vectors": model.support_vectors_.tolist(),
        "dual_coef": model.dual_coef_[0].tolist(),
    }


class OcsvmEvaluator:
    """Оценка несходства D(z) по сохранённым параметрам модели (только numpy)."""

    def __init__(self, params: dict) -> None:
        self._sv = np.asarray(params["support_vectors"], dtype=float)
        self._alpha = np.asarray(params["dual_coef"], dtype=float)
        self._gamma = float(params["gamma"])
        self._alpha_sum = float(self._alpha.sum())

    def kernel_sum(self, z: np.ndarray) -> np.ndarray:
        """g(z) для каждой строки z (n × p); совпадает с score_samples sklearn."""
        sq = ((z[:, None, :] - self._sv[None, :, :]) ** 2).sum(axis=2)
        return np.exp(-self._gamma * sq) @ self._alpha

    def dissimilarity(self, z: np.ndarray) -> np.ndarray:
        """D(z) = 1 − g(z)/Σα для каждой строки z, в пределах [0, 1]."""
        return np.clip(1.0 - self.kernel_sum(z) / self._alpha_sum, 0.0, 1.0)
