"""Пороговое правило принятия решения и накопление уверенности.

Шкала оценок. Для метода M нормированное расстояние r = d_M(x) / d_ref,M,
где d_ref — калибровочное расстояние шаблона (keyauth.scoring.build).
Оценка подлинности
    s = 2^(−r) ∈ (0, 1],
s = 1 при точном совпадении с центром шаблона, s = 0,5 на границе
калибровочного квантиля легитимного пользователя, s → 0 при удалении.

Вход: вектор принимается, если s ≥ login_threshold и не сработал детектор
повтора. Критерий повтора считается по метрике replay_method (по умолчанию
масштабированное манхэттенское), которая может отличаться от метода решения.

Непрерывный режим: каждое окно даёт голос v = 1, если s ≥ θ, иначе 0
(θ — continuous_threshold). Уверенность накапливается экспоненциальным
сглаживанием
    C_t = λ·C_{t−1} + (1 − λ)·v_t,   C_0 = 1,
λ — confidence_decay, то есть C_t — экспоненциально взвешенная доля принятых
окон. При C_t < confidence_block — блокировка станции. При λ = 0,9 и
порог блокировки 0,3 серия из 12 отклонённых окон подряд блокирует станцию
(0,9^12 ≈ 0,28). Бинарный голос выбран вместо мягкого min(1, s/θ): при мягком
голосе злоумышленник с устойчивой оценкой s ≈ 0,4·θ удерживал бы уверенность
около 0,4 и не блокировался бы никогда
(переключение на экран проверки). Окна с долей наблюдаемых признаков ниже
min_window_coverage не голосуют. Срабатывание детектора повтора — немедленная
блокировка.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Mapping, Optional, Sequence

import numpy as np

from ..features.continuous import vectorize
from ..model.method import Method
from ..model.policy import Policy
from ..model.template import Template
from .methods import ModelParams, as_matrix, raw_distances
from .replay import injected_over_limit, too_close_to_template


def score_from_normalized(r: np.ndarray | float) -> np.ndarray | float:
    """Оценка подлинности s = 2^(−r)."""
    return np.exp2(-np.asarray(r)) if isinstance(r, np.ndarray) else math.pow(2.0, -r)


class TemplateScorer:
    """Расстояния и оценки относительно одного шаблона.

    Создаётся один раз на шаблон (параметры переводятся в numpy при создании).
    """

    def __init__(self, template: Template) -> None:
        template.validate()
        self.template = template
        self._params = ModelParams.from_template(template)
        self._p = len(template.feature_order)

    def check_method(self, method: Method) -> None:
        if method not in self.template.available_methods():
            raise ValueError(f"метод {method.value} недоступен в шаблоне")

    def distances(self, x: np.ndarray, method: Method) -> np.ndarray:
        """Сырые расстояния для вектора или пакета векторов."""
        self.check_method(method)
        return raw_distances(self._params, as_matrix(x, self._p), method)

    def normalized(self, x: np.ndarray, method: Method) -> np.ndarray:
        """Нормированные расстояния r = d / d_ref."""
        d_ref = self.template.calibration[method.value]["d_ref"]
        return self.distances(x, method) / d_ref

    def scores(self, x: np.ndarray, method: Method) -> np.ndarray:
        """Оценки подлинности s = 2^(−r)."""
        return score_from_normalized(self.normalized(x, method))


# --------------------------------------------------------------------------
# Проверка при входе
# --------------------------------------------------------------------------

class LoginOutcome(Enum):
    ACCEPT = "accept"
    REJECT = "reject"                        # ритм не соответствует шаблону
    REPLAY = "replay"                        # неестественно точное совпадение
    TEMPLATE_MISMATCH = "template_mismatch"  # длина вектора != шаблону (смена пароля)
    DEFECTIVE_INPUT = "defective_input"      # дефект ввода — попросить повторить


@dataclass(frozen=True)
class LoginResult:
    outcome: LoginOutcome
    score: Optional[float] = None
    normalized_distance: Optional[float] = None

    @property
    def accepted(self) -> bool:
        return self.outcome is LoginOutcome.ACCEPT


def verify_login(scorer: TemplateScorer, policy: Policy,
                 vector: Optional[np.ndarray]) -> LoginResult:
    """Решение по ритму ввода пароля.

    vector — позиционный вектор (features.fixed_text) или None при дефекте.
    Вызывать после успешной проверки пароля (LogonUserW): только тогда
    несовпадение длины означает смену пароля Windows. Признаки извлекать без
    expected_length, иначе смена пароля неотличима от дефекта.
    """
    t = scorer.template
    if t.mode != "login":
        raise ValueError("для проверки входа нужен шаблон режима login")
    if vector is None:
        return LoginResult(LoginOutcome.DEFECTIVE_INPUT)
    vec = np.asarray(vector, dtype=float)
    if vec.ndim != 1 or vec.shape[0] != len(t.feature_order):
        return LoginResult(LoginOutcome.TEMPLATE_MISMATCH)
    method = Method(policy.login_method)
    r = float(scorer.normalized(vec, method)[0])
    s = float(score_from_normalized(r))
    r_replay = float(scorer.normalized(vec, Method(policy.replay_method))[0])
    if too_close_to_template(r_replay, policy):
        outcome = LoginOutcome.REPLAY
    elif s >= policy.login_threshold:
        outcome = LoginOutcome.ACCEPT
    else:
        outcome = LoginOutcome.REJECT
    return LoginResult(outcome, s, r)


# --------------------------------------------------------------------------
# Непрерывный режим
# --------------------------------------------------------------------------

class ConfidenceTracker:
    """Экспоненциальное накопление уверенности по голосам окон."""

    def __init__(self, policy: Policy) -> None:
        self._decay = policy.confidence_decay
        self._threshold = policy.continuous_threshold
        self._block = policy.confidence_block
        self.confidence = 1.0

    def reset(self) -> None:
        """Сброс после успешной проверки на экране проверки."""
        self.confidence = 1.0

    def vote(self, score: float) -> float:
        """Голос окна: 1, если s ≥ θ, иначе 0."""
        return 1.0 if score >= self._threshold else 0.0

    def update(self, score: float) -> float:
        """Учитывает оценку окна и возвращает новую уверенность."""
        self.confidence = self._decay * self.confidence + (1.0 - self._decay) * self.vote(score)
        return self.confidence

    @property
    def below_block(self) -> bool:
        return self.confidence < self._block


class WindowVerdict(Enum):
    ACCEPT = "accept"                    # s >= θ
    REJECT = "reject"                    # s < θ (голос снижает уверенность)
    INSUFFICIENT = "insufficient"        # мало признаков шаблона — окно не голосует
    REPLAY_DISTANCE = "replay_distance"  # неестественно точное совпадение
    REPLAY_INJECTED = "replay_injected"  # программно внедрённые события


@dataclass(frozen=True)
class WindowResult:
    verdict: WindowVerdict
    confidence: float
    block: bool                          # требуется блокировка станции
    coverage: float
    score: Optional[float] = None
    normalized_distance: Optional[float] = None


class ContinuousScorer:
    """Оценка окон свободного набора и решение о блокировке."""

    def __init__(self, template: Template, policy: Policy) -> None:
        if template.mode != "continuous":
            raise ValueError("для непрерывного режима нужен шаблон режима continuous")
        self._scorer = TemplateScorer(template)
        self._method = Method(policy.continuous_method)
        self._replay_method = Method(policy.replay_method)
        self._scorer.check_method(self._method)
        self._scorer.check_method(self._replay_method)
        self._policy = policy
        self._order = list(template.feature_order)
        self._impute = dict(zip(template.feature_order, template.feature_mean))
        self.tracker = ConfidenceTracker(policy)

    def coverage(self, features: Mapping[str, Sequence[float]]) -> float:
        """Доля признаков шаблона, наблюдаемых в окне."""
        return sum(1 for name in self._order if name in features) / len(self._order)

    def feature_vector(self, features: Mapping[str, Sequence[float]]) -> np.ndarray:
        """Вектор окна в порядке feature_order (с импутацией средним шаблона).

        Нужен внешней проверке повтора по недавним векторам (RecentVectorsGuard).
        """
        return vectorize(dict(features), self._order, self._impute)

    def evaluate_window(self, features: Mapping[str, Sequence[float]],
                        injected_count: int = 0) -> WindowResult:
        """Обрабатывает одно окно: признаки (extract_window) и число
        внедрённых событий в нём."""
        cov = self.coverage(features)
        if injected_over_limit(injected_count, self._policy):
            return WindowResult(WindowVerdict.REPLAY_INJECTED, self.tracker.confidence,
                                True, cov)
        if cov < self._policy.min_window_coverage:
            return WindowResult(WindowVerdict.INSUFFICIENT, self.tracker.confidence,
                                self.tracker.below_block, cov)
        vec = vectorize(dict(features), self._order, self._impute)
        r = float(self._scorer.normalized(vec, self._method)[0])
        s = float(score_from_normalized(r))
        r_replay = float(self._scorer.normalized(vec, self._replay_method)[0])
        if too_close_to_template(r_replay, self._policy):
            return WindowResult(WindowVerdict.REPLAY_DISTANCE, self.tracker.confidence,
                                True, cov, s, r)
        self.tracker.update(s)
        verdict = (WindowVerdict.ACCEPT if s >= self._policy.continuous_threshold
                   else WindowVerdict.REJECT)
        return WindowResult(verdict, self.tracker.confidence, self.tracker.below_block,
                            cov, s, r)
