"""Метрики качества и доверительные интервалы.

Соглашение: оценка ``s`` тем выше, чем больше вектор похож на шаблон владельца
(``s = 2^(−r)`` прототипа). Легитимная попытка должна давать высокую оценку,
чужая — низкую.

* FAR(θ) = доля чужих попыток с ``s ≥ θ`` (ложный доступ);
* FRR(θ) = доля попыток владельца с ``s < θ`` (ложный отказ);
* EER — равный уровень ошибок (точка пересечения FAR и FRR);
* ROC — зависимость доли верных приёмов владельца (1 − FRR) от FAR.

Доверительные интервалы для EER — бутстрепом по участникам (участники
независимы, попытки одного участника — нет), для долей (FAR, FRR, ВОКПА, ВОКПБП)
— точным интервалом Клоппера–Пирсона.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping, Optional

import numpy as np
from scipy import stats


@dataclass(frozen=True)
class RocResult:
    thresholds: np.ndarray
    far: np.ndarray
    frr: np.ndarray
    eer: float
    eer_threshold: float
    auc: float
    n_genuine: int
    n_impostor: int

    @property
    def tar(self) -> np.ndarray:
        return 1.0 - self.frr


def roc_eer(genuine: np.ndarray, impostor: np.ndarray) -> RocResult:
    """ROC и EER по оценкам владельца и чужих (большая оценка — «свой»).

    Реализация векторизована (поиск по отсортированным массивам), чтобы
    бутстреп по участникам оставался вычислимым на больших наборах оценок.
    """
    genuine = np.asarray(genuine, dtype=float)
    impostor = np.asarray(impostor, dtype=float)
    if genuine.size == 0 or impostor.size == 0:
        raise ValueError("нужны непустые наборы оценок владельца и чужих")
    gen_sorted = np.sort(genuine)
    imp_sorted = np.sort(impostor)
    thr = np.unique(np.concatenate([genuine, impostor]))
    mids = (thr[:-1] + thr[1:]) / 2.0
    grid = np.concatenate([[-np.inf], mids, [np.inf]])
    # FAR(t) = доля чужих >= t; FRR(t) = доля владельца < t.
    far = 1.0 - np.searchsorted(imp_sorted, grid, side="left") / imp_sorted.size
    frr = np.searchsorted(gen_sorted, grid, side="left") / gen_sorted.size
    eer, eer_thr = _eer_crossing(grid, far, frr)
    # AUC = P(оценка владельца > оценки чужого) (статистика Манна–Уитни).
    left = np.searchsorted(imp_sorted, gen_sorted, side="left")
    right = np.searchsorted(imp_sorted, gen_sorted, side="right")
    auc = float(np.mean(left + 0.5 * (right - left)) / imp_sorted.size)
    return RocResult(grid, far, frr, eer, eer_thr, auc, genuine.size, impostor.size)


def _eer_crossing(thr: np.ndarray, far: np.ndarray, frr: np.ndarray) -> tuple[float, float]:
    """Точка пересечения FAR и FRR (линейная интерполяция по порогу)."""
    diff = far - frr
    sign = np.sign(diff)
    idx = np.where(np.diff(sign) != 0)[0]
    if idx.size == 0:
        k = int(np.argmin(np.abs(diff)))
        return float((far[k] + frr[k]) / 2.0), float(thr[k])
    i = idx[0]
    d0, d1 = diff[i], diff[i + 1]
    w = 0.0 if d1 == d0 else d0 / (d0 - d1)
    eer = float(far[i] + w * (far[i + 1] - far[i]))
    t0, t1 = thr[i], thr[i + 1]
    if not np.isfinite(t0):
        t0 = thr[i + 1]
    if not np.isfinite(t1):
        t1 = thr[i]
    return eer, float(t0 + w * (t1 - t0))


def far_frr_at(genuine: np.ndarray, impostor: np.ndarray, threshold: float) -> tuple[float, float]:
    """FAR и FRR при фиксированном пороге (например, рабочий порог политики)."""
    far = float(np.mean(np.asarray(impostor, dtype=float) >= threshold))
    frr = float(np.mean(np.asarray(genuine, dtype=float) < threshold))
    return far, frr


def bootstrap_eer(per_participant: Mapping[str, tuple[np.ndarray, np.ndarray]],
                  n_boot: int, rng: np.random.Generator, impostor_cap: int = 2000) -> dict:
    """Бутстреп EER по участникам.

    ``per_participant`` сопоставляет участнику пару (оценки владельца, оценки
    чужих против его шаблона). На каждой итерации участники выбираются
    с возвращением, оценки объединяются, считается общий EER. Точечная оценка
    считается на всех данных; для интервала набор чужих оценок каждого участника
    при необходимости прореживается до ``impostor_cap`` (EER — распределительная
    статистика, устойчива к прореживанию), иначе повторные сортировки сотен тысяч
    оценок делают бутстреп неоправданно долгим.
    """
    pids = list(per_participant)
    gen_all = np.concatenate([per_participant[p][0] for p in pids])
    imp_all = np.concatenate([per_participant[p][1] for p in pids])
    point = roc_eer(gen_all, imp_all).eer
    if n_boot <= 0:
        return {"eer": point, "ci_low": point, "ci_high": point, "n_boot": 0}
    gens = [per_participant[p][0] for p in pids]
    imps = []
    for p in pids:
        im = per_participant[p][1]
        if impostor_cap and im.size > impostor_cap:
            im = rng.choice(im, size=impostor_cap, replace=False)
        imps.append(im)
    idx = np.arange(len(pids))
    samples = np.empty(n_boot)
    for b in range(n_boot):
        pick = rng.choice(idx, size=len(idx), replace=True)
        g = np.concatenate([gens[i] for i in pick])
        im = np.concatenate([imps[i] for i in pick])
        samples[b] = roc_eer(g, im).eer
    lo, hi = np.percentile(samples, [2.5, 97.5])
    return {"eer": point, "ci_low": float(lo), "ci_high": float(hi), "n_boot": int(n_boot)}


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Точный доверительный интервал Клоппера–Пирсона для доли k/n."""
    if n == 0:
        return 0.0, 1.0
    lo = 0.0 if k == 0 else float(stats.beta.ppf(alpha / 2, k, n - k + 1))
    hi = 1.0 if k == n else float(stats.beta.ppf(1 - alpha / 2, k + 1, n - k))
    return lo, hi


def rate_with_ci(k: int, n: int, alpha: float = 0.05) -> dict:
    """Доля k/n с интервалом Клоппера–Пирсона."""
    lo, hi = clopper_pearson(k, n, alpha)
    return {"k": int(k), "n": int(n), "rate": (k / n if n else 0.0),
            "ci_low": lo, "ci_high": hi}


def rule_of_three_upper(n: int) -> float:
    """Верхняя 95 %-я граница вероятности при нуле наблюдённых событий (3/n)."""
    return 3.0 / n if n > 0 else 1.0
