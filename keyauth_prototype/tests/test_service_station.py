"""Координатор станции: блокировка чужого набора, повторная проверка, реакция."""
import numpy as np

from keyauth.config import Config
from keyauth.crypto.aes_gcm import AesGcmCipher
from keyauth.crypto.artifacts import issue_policy, issue_template
from keyauth.crypto.ed25519 import Ed25519Signer, Ed25519Verifier, generate_keypair
from keyauth.model import Policy
from keyauth.service import (
    DictByteStore, InMemoryAuditLog, LoginDecision, StationCache, StationService,
)
from keyauth.service.audit import AuditKind

from synthetic import (
    frames_from_events, login_key_times, login_user, make_continuous_template,
    make_login_template, typing_events, typing_user,
)
from keyauth.platform_.fakes import FakeClock, FakeSessionController, IdentityKeyStore

PRIV, PUB = generate_keypair()
SIGNER = Ed25519Signer()
USER, PWD, STATION, SID = "alice", "secret", "ws1", "S-1-5-21-1111111111-2222222222-3333333333-1001"


def _build_station(rng, with_continuous=True):
    login_profile = login_user(rng)
    typing_profile = typing_user(rng)
    policy = Policy()
    audit = InMemoryAuditLog()
    store = DictByteStore()
    cache = StationCache(store, AesGcmCipher(), IdentityKeyStore(), Ed25519Verifier(), PUB,
                         user_id=SID, station_id=STATION, audit=audit)
    cache.save_policy(issue_policy(policy, SIGNER, PRIV))
    cache.save_template(issue_template(make_login_template(rng, login_profile), SIGNER, PRIV), "login")
    if with_continuous:
        cont = make_continuous_template(rng, policy, typing_profile)
        cache.save_template(issue_template(cont, SIGNER, PRIV), "continuous")
    clock = FakeClock()
    session = FakeSessionController({USER: PWD}, {USER: SID})
    svc = StationService(config=Config(policy=policy), cache=cache, clock=clock,
                         session=session, audit=audit, user_id=SID, station_id=STATION)
    return svc, audit, session, login_profile, typing_profile, clock


def test_impostor_blocks_then_reverification_restores():
    rng = np.random.default_rng(90)
    svc, audit, session, login_profile, typing_profile, clock = _build_station(rng)
    impostor = typing_user(rng)
    frames = frames_from_events(typing_events(rng, impostor, 600), clock.frequency())
    svc.on_agent_frames(frames)
    assert svc.blocked
    assert "switch_to_verification_desktop" in session.actions

    # Владелец проходит повторную проверку на экране проверки.
    decision = svc.submit_verification(USER, PWD, login_key_times(rng, login_profile))
    assert decision is LoginDecision.ACCEPT
    assert not svc.blocked
    assert audit.count(AuditKind.REVERIFY_PASSED) == 1


def test_genuine_typing_does_not_block():
    rng = np.random.default_rng(91)
    svc, audit, session, _, typing_profile, clock = _build_station(rng)
    frames = frames_from_events(typing_events(rng, typing_profile, 600), clock.frequency())
    svc.on_agent_frames(frames)
    assert not svc.blocked
    assert session.actions == []


def test_wrong_password_on_login():
    rng = np.random.default_rng(92)
    svc, _, _, login_profile, _, _ = _build_station(rng)
    assert svc.submit_verification(USER, "bad", login_key_times(rng, login_profile)) \
        is LoginDecision.WRONG_PASSWORD


def test_agent_exit_logs_off():
    rng = np.random.default_rng(93)
    svc, audit, session, *_ = _build_station(rng)
    svc.on_agent_exit()
    assert "logoff_session" in session.actions
    assert audit.count(AuditKind.AGENT_EXIT) == 1


def test_station_without_continuous_template_runs_login_only():
    rng = np.random.default_rng(94)
    svc, _, _, login_profile, _, clock = _build_station(rng, with_continuous=False)
    assert not svc.continuous_active
    # События от агента не приводят к сбоям, пока нет шаблона непрерывного режима.
    svc.on_agent_frames(frames_from_events(
        typing_events(rng, typing_user(rng), 100), clock.frequency()))
    assert not svc.blocked


def test_session_logon_calls_controller():
    rng = np.random.default_rng(95)
    svc, audit, session, *_ = _build_station(rng)
    seen = []
    session.verify_session_logon = lambda sid: seen.append(sid)
    svc.on_session_logon(2)
    assert seen == [2]
