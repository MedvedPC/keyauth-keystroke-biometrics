"""Модуль входа: пароль, ритм, лимит неудач, смена пароля, повтор записи."""
import numpy as np

from keyauth.config import FeatureConfig
from keyauth.model import Policy
from keyauth.scoring import RecentVectorsGuard
from keyauth.scoring.decision import TemplateScorer
from keyauth.service import AuditKind, InMemoryAuditLog, LoginDecision, LoginVerifier, Reactor

from synthetic import login_key_times, login_user, make_login_template
from keyauth.platform_.fakes import FakeSessionController

POLICY = Policy()
CFG = FeatureConfig()
USER, PWD, SID = "alice", "secret", "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _verifier(template, session=None, saved=None):
    audit = InMemoryAuditLog()
    session = session or FakeSessionController({USER: PWD}, {USER: SID})
    guard = RecentVectorsGuard(template.feature_mad, POLICY.recent_vectors_count,
                               POLICY.recent_vectors_min_distance)
    v = LoginVerifier(TemplateScorer(template), POLICY, CFG, guard,
                      Reactor(session, audit), audit, session.verify_windows_password,
                      persist_recent=(saved.append if saved is not None else None),
                      resolve_sid=session.account_sid)
    return v, audit, session


def test_wrong_password_short_circuits():
    rng = np.random.default_rng(70)
    owner = login_user(rng)
    v, audit, _ = _verifier(make_login_template(rng, owner))
    assert v.attempt(USER, "nope", login_key_times(rng, owner)) is LoginDecision.WRONG_PASSWORD
    assert not audit.events                      # ритм не оценивался


def test_genuine_accept_and_persist():
    rng = np.random.default_rng(71)
    owner = login_user(rng)
    saved = []
    v, audit, _ = _verifier(make_login_template(rng, owner), saved=saved)
    assert v.attempt(USER, PWD, login_key_times(rng, owner)) is LoginDecision.ACCEPT
    assert audit.count(AuditKind.LOGIN_SUCCESS) == 1
    assert saved


def test_ritm_failures_lock_account_and_logoff():
    rng = np.random.default_rng(72)
    owner = login_user(rng)
    v, audit, session = _verifier(make_login_template(rng, owner))
    impostor = login_user(rng)
    decisions = [v.attempt(USER, PWD, login_key_times(rng, impostor))
                 for _ in range(POLICY.max_ritm_failures)]
    assert decisions[-1] is LoginDecision.ACCOUNT_LOCKED
    assert decisions[:-1] == [LoginDecision.RITM_REJECT] * (POLICY.max_ritm_failures - 1)
    assert "logoff_session" in session.actions
    assert audit.count(AuditKind.ACCOUNT_LOCKED) == 1


def test_defective_input_asks_retry():
    rng = np.random.default_rng(73)
    owner = login_user(rng)
    v, audit, _ = _verifier(make_login_template(rng, owner))
    broken = login_key_times(rng, owner)
    broken[2] = (broken[2][0], broken[2][0])     # нулевое удержание -> дефект
    assert v.attempt(USER, PWD, broken) is LoginDecision.RETRY
    assert audit.count(AuditKind.LOGIN_DEFECT) == 1


def test_password_change_triggers_reregistration():
    rng = np.random.default_rng(74)
    owner = login_user(rng)
    v, audit, _ = _verifier(make_login_template(rng, owner))
    shorter = login_key_times(rng, owner)[:9]    # длина вектора не совпадёт с шаблоном
    assert v.attempt(USER, PWD, shorter) is LoginDecision.REREGISTRATION_REQUIRED
    assert audit.count(AuditKind.REREGISTRATION_REQUIRED) == 1


def test_recorded_replay_rejected():
    rng = np.random.default_rng(75)
    owner = login_user(rng)
    v, audit, _ = _verifier(make_login_template(rng, owner))
    sample = login_key_times(rng, owner)
    assert v.attempt(USER, PWD, sample) is LoginDecision.ACCEPT
    # Точный повтор того же ввода — почти совпадает с запомненным вектором.
    assert v.attempt(USER, PWD, sample) is LoginDecision.RITM_REJECT
    assert any(e.fields.get("reason") == "recent_vector"
               for e in audit.events if e.kind is AuditKind.LOGIN_REPLAY)
