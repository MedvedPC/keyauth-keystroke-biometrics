"""Детектор атаки повтором.

Признаки программно воспроизведённого ввода:
1. Неестественно точное совпадение с шаблоном: нормированное расстояние
   r = d / d_ref меньше replay_min_distance. Живой человек не повторяет свой
   средний ритм точно; синтезированный по центру шаблона ввод — повторяет.
2. Флаг программного внедрения LLKHF_INJECTED (только непрерывный режим,
   события идут из хука): в окне больше max_injected_per_window внедрённых
   событий. Экран проверки читает события собственного окна, поэтому для
   входа этот признак не применяется.
3. Превышение человеческой скорости ввода фиксируется на уровне канала
   агент–служба (квота quota_max_events_per_sec) — в службе, не здесь.

Ограничение (описывается в записке): повтор ранее записанного настоящего
ввода без изменений находится от шаблона на типичном для пользователя
расстоянии и критерием 1 не обнаруживается; против программного варианта
такой атаки работает критерий 2.
"""
from __future__ import annotations

from ..model.policy import Policy


def too_close_to_template(normalized_distance: float, policy: Policy) -> bool:
    """Критерий 1: слишком малое отклонение от шаблона."""
    return normalized_distance < policy.replay_min_distance


def injected_over_limit(injected_count: int, policy: Policy) -> bool:
    """Критерий 2: в окне больше допустимого числа внедрённых событий."""
    if injected_count < 0:
        raise ValueError("injected_count: ожидается >= 0")
    return injected_count > policy.max_injected_per_window


class RecentVectorsGuard:
    """Защита от повтора ранее записанного настоящего ввода (решение от 05.10.2026).

    Повтор записанного живого ввода лежит на типичном для пользователя
    расстоянии от шаблона, поэтому критерий «слишком близко к шаблону» его не
    ловит. Здесь хранятся K последних принятых векторов признаков (таймингов,
    без кодов клавиш) и новый вектор отвергается, если он почти совпадает хотя
    бы с одним из них. Мера — среднее по признакам отклонение в единицах
    среднего абсолютного отклонения шаблона:
        D(a, b) = (1/p) · Σ_j |a_j − b_j| / mad_j,
    величина порядка 1 для двух независимых живых вводов и близкая к нулю для
    точного воспроизведения записи. Порог — recent_vectors_min_distance.

    Векторы хранятся службой станции в зашифрованном кэше (keyauth.service.cache);
    при смене шаблона набор сбрасывается (векторы в другом feature_order
    несопоставимы).
    """

    def __init__(self, mad: "np.ndarray | list[float]", count: int,
                 min_distance: float,
                 initial: "list[list[float]] | None" = None) -> None:
        import numpy as np  # локальный импорт: модуль не тянет numpy ради интерфейсов
        from collections import deque
        self._mad = np.asarray(mad, dtype=float)
        if self._mad.ndim != 1 or np.any(self._mad <= 0):
            raise ValueError("mad: ожидается вектор положительных масштабов")
        if count < 0:
            raise ValueError("count: ожидается >= 0")
        self._count = count
        self._min = float(min_distance)
        self._recent: "deque" = deque(maxlen=count) if count else deque(maxlen=1)
        if count and initial:
            for v in initial:
                self._recent.append(self._as_vector(v))

    def _as_vector(self, v) -> "np.ndarray":
        import numpy as np
        arr = np.asarray(v, dtype=float)
        if arr.shape != self._mad.shape or not np.all(np.isfinite(arr)):
            raise ValueError("вектор несопоставим с масштабом шаблона")
        return arr

    def nearest_distance(self, vector) -> float:
        """Минимальное D(vector, r) по хранимым векторам; inf, если их нет."""
        import numpy as np
        vec = self._as_vector(vector)
        if not self._recent:
            return float("inf")
        return min(float(np.mean(np.abs(vec - r) / self._mad)) for r in self._recent)

    def is_replay(self, vector) -> bool:
        """Новый вектор почти совпадает с одним из недавних принятых."""
        if self._count == 0:
            return False
        return self.nearest_distance(vector) < self._min

    def remember(self, vector) -> None:
        """Запоминает принятый вектор (если хранение включено)."""
        if self._count:
            self._recent.append(self._as_vector(vector))

    def snapshot(self) -> "list[list[float]]":
        """Текущие векторы для записи в кэш."""
        return [r.tolist() for r in self._recent]
