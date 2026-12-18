"""Модуль непрерывного контроля: пропуск своего, блокировка чужого и инъекций."""
import numpy as np

from keyauth.config import FeatureConfig
from keyauth.model import Policy
from keyauth.scoring import RecentVectorsGuard
from keyauth.scoring.decision import ContinuousScorer
from keyauth.service import AuditKind, ContinuousMonitor, InMemoryAuditLog, Reactor

from synthetic import make_continuous_template, typing_events, typing_user
from keyauth.platform_.fakes import FakeSessionController

POLICY = Policy()
CFG = FeatureConfig()


def _monitor(template, saved=None):
    audit = InMemoryAuditLog()
    session = FakeSessionController()
    guard = RecentVectorsGuard(template.feature_mad, POLICY.recent_vectors_count,
                               POLICY.recent_vectors_min_distance)
    mon = ContinuousMonitor(ContinuousScorer(template, POLICY), CFG,
                            POLICY.window_keystrokes, POLICY.window_step, guard,
                            Reactor(session, audit), audit,
                            persist_recent=(saved.append if saved is not None else None))
    return mon, audit, session


def test_genuine_stream_not_blocked_and_persists_recent():
    rng = np.random.default_rng(60)
    owner = typing_user(rng)
    t = make_continuous_template(rng, POLICY, owner)
    saved = []
    mon, audit, session = _monitor(t, saved)
    mon.add_events(typing_events(rng, owner, 600))
    mon.process()
    assert not mon.blocked
    assert session.actions == []
    assert saved                                     # принятые векторы сохранялись


def test_impostor_stream_blocks_and_switches_desktop():
    rng = np.random.default_rng(62)
    t = make_continuous_template(rng, POLICY, typing_user(rng))
    mon, audit, session = _monitor(t)
    mon.add_events(typing_events(rng, typing_user(rng), 600))   # другой профиль
    mon.process()
    assert mon.blocked
    assert "switch_to_verification_desktop" in session.actions
    assert audit.count(AuditKind.CONTINUOUS_BLOCK) == 1


def test_injected_events_block_immediately():
    rng = np.random.default_rng(63)
    owner = typing_user(rng)
    t = make_continuous_template(rng, POLICY, owner)
    mon, audit, session = _monitor(t)
    mon.add_events(typing_events(rng, owner, 60, injected=True))
    mon.process()
    assert mon.blocked
    assert any(e.fields.get("reason") == "injected"
               for e in audit.events if e.kind is AuditKind.CONTINUOUS_REPLAY)


def test_reset_clears_block():
    rng = np.random.default_rng(64)
    t = make_continuous_template(rng, POLICY, typing_user(rng))
    mon, _, _ = _monitor(t)
    mon.add_events(typing_events(rng, typing_user(rng), 600))
    mon.process()
    assert mon.blocked
    mon.reset()
    assert not mon.blocked


class _FakeScorer:
    """Подмена ContinuousScorer: заданное покрытие и один и тот же вектор."""

    def __init__(self, vector, coverage):
        self._vec = np.asarray(vector, float)
        self._cov = coverage
        from keyauth.scoring.decision import ConfidenceTracker
        self.tracker = ConfidenceTracker(POLICY)

    def evaluate_window(self, features, injected_count=0):
        from keyauth.scoring.decision import WindowResult, WindowVerdict
        return WindowResult(WindowVerdict.ACCEPT, 1.0, False, self._cov, 1.0)

    def feature_vector(self, features):
        return self._vec


def _monitor_with(scorer, replay_min_coverage):
    audit = InMemoryAuditLog()
    session = FakeSessionController()
    guard = RecentVectorsGuard(np.ones(3), POLICY.recent_vectors_count,
                               POLICY.recent_vectors_min_distance)
    mon = ContinuousMonitor(scorer, CFG, POLICY.window_keystrokes, POLICY.window_step,
                            guard, Reactor(session, audit), audit,
                            replay_min_coverage=replay_min_coverage)
    return mon, audit, session


def test_replay_check_needs_enough_coverage():
    """Окно с низким покрытием не считается повтором (находка 13.12.2026).

    Недостающие признаки импутируются средним шаблона, поэтому два разных окна
    с низким покрытием сближаются: без порога покрытия детектор даёт ложный
    повтор. Проверяем ровно это: одинаковый вектор при покрытии 0,5 — не повтор,
    при покрытии 0,9 — повтор.
    """
    vec = [0.5, 0.5, 0.5]
    low, audit_low, session_low = _monitor_with(_FakeScorer(vec, 0.5),
                                                POLICY.replay_min_coverage)
    for _ in range(3):                       # первые окна запоминаются? нет — покрытие мало
        low._evaluate([])
    assert not low.blocked and session_low.actions == []

    full, audit_full, session_full = _monitor_with(_FakeScorer(vec, 0.9),
                                                   POLICY.replay_min_coverage)
    full._evaluate([])                       # первое окно принято и запомнено
    assert not full.blocked
    full._evaluate([])                       # почти точное совпадение — повтор
    assert full.blocked
    assert session_full.actions                              # станция заблокирована
    assert audit_full.count(AuditKind.CONTINUOUS_REPLAY) == 1
