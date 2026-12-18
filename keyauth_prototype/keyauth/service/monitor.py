"""Модуль непрерывного контроля станции.

Собирает окна свободного набора, оценивает их (ContinuousScorer), накапливает
уверенность и при падении ниже порога или срабатывании детектора повтора
запускает реакцию (блокировку станции). Проверка повтора записанного ввода
по недавним принятым векторам (RecentVectorsGuard) выполняется здесь, перед
принятием окна; принятые векторы запоминаются и сохраняются в кэш. Признаки
принятых окон с оценкой не ниже adaptation_min_score передаются обработчику
on_accepted (буфер адаптации шаблона).
"""
from __future__ import annotations

from typing import Callable, Optional

from ..config import FeatureConfig
from ..features import continuous
from ..scoring.decision import ContinuousScorer, WindowResult, WindowVerdict
from ..scoring.replay import RecentVectorsGuard
from .audit import AuditKind, AuditLog
from .reaction import Reactor
from .windowing import WindowSlicer


class ContinuousMonitor:
    def __init__(self, scorer: ContinuousScorer, feature_cfg: FeatureConfig,
                 window_size: int, window_step: int, guard: RecentVectorsGuard,
                 reactor: Reactor, audit: AuditLog,
                 persist_recent: Optional[Callable[[list], None]] = None, *,
                 on_accepted: Optional[Callable[[dict, float], None]] = None,
                 adaptation_min_score: float = 1.0,
                 replay_min_coverage: float = 0.0) -> None:
        self._scorer = scorer
        self._on_accepted = on_accepted
        self._adapt_min = adaptation_min_score
        self._cfg = feature_cfg
        self._guard = guard
        self._reactor = reactor
        self._audit = audit
        self._persist = persist_recent
        self._replay_min_cov = float(replay_min_coverage)
        self._slicer = WindowSlicer(window_size, window_step)
        self.blocked = False

    @property
    def confidence(self) -> float:
        """Текущая накопленная уверенность (для журнала службы и стенда)."""
        return float(self._scorer.tracker.confidence)

    def add_events(self, events: list) -> None:
        self._slicer.add(events)

    def process(self) -> list[WindowResult]:
        """Оценивает готовые окна; возвращает результаты по порядку."""
        results: list[WindowResult] = []
        for window in self._slicer.pop():
            if self.blocked:
                break
            results.append(self._evaluate(window))
        return results

    def reset(self) -> None:
        """После успешной повторной проверки на экране проверки."""
        self._scorer.tracker.reset()
        self._slicer.clear()
        self.blocked = False

    def _evaluate(self, window: list) -> WindowResult:
        injected = sum(1 for e in window if e.is_down and e.injected)
        feats = continuous.extract_window(window, self._cfg)
        res = self._scorer.evaluate_window(feats, injected)
        if res.verdict is WindowVerdict.ACCEPT:
            # Детектор повтора смотрит только окна с достаточным покрытием: у окон
            # с низким покрытием недостающие признаки импутируются средним шаблона,
            # и два разных окна сближаются, давая ложное срабатывание (13.12.2026).
            enough = res.coverage >= self._replay_min_cov
            vec = self._scorer.feature_vector(feats)
            if enough and self._guard.is_replay(vec):
                self._audit.emit(AuditKind.CONTINUOUS_REPLAY, reason="recent_vector",
                                 confidence=round(res.confidence, 4))
                self._block(res)
                return res
            if enough:
                self._guard.remember(vec)
                if self._persist is not None:
                    self._persist(self._guard.snapshot())
            if (self._on_accepted is not None and res.score is not None
                    and res.score >= self._adapt_min):
                self._on_accepted(feats, float(res.score))
        elif res.verdict is WindowVerdict.REPLAY_INJECTED:
            self._audit.emit(AuditKind.CONTINUOUS_REPLAY, reason="injected")
        elif res.verdict is WindowVerdict.REPLAY_DISTANCE:
            self._audit.emit(AuditKind.CONTINUOUS_REPLAY, reason="too_close_to_template")
        if res.block:
            self._block(res)
        return res

    def _block(self, res: WindowResult) -> None:
        if self.blocked:
            return
        self.blocked = True
        self._audit.emit(AuditKind.CONTINUOUS_BLOCK, confidence=round(res.confidence, 4),
                         verdict=res.verdict.value)
        self._reactor.lock_station()
