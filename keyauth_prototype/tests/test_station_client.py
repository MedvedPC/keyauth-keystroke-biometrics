"""Станция: исходящая очередь аудита, период обучения, буфер адаптации,
проверка владельца учётной записи, открытый и закрытый отказ."""
import numpy as np
import pytest

from keyauth.config import FeatureConfig
from keyauth.crypto.aes_gcm import AesGcmCipher
from keyauth.crypto.ed25519 import Ed25519Verifier, generate_keypair
from keyauth.model import Policy
from keyauth.platform_.fakes import FakeSessionController, IdentityKeyStore
from keyauth.scoring import RecentVectorsGuard
from keyauth.scoring.decision import TemplateScorer
from keyauth.service import (
    AdaptationBuffer, AuditOutbox, DictByteStore, FailClosedVerifier, FailOpenVerifier,
    IncidentTap, InMemoryAuditLog, LoginDecision, LoginVerifier, Reactor, StationCache,
    TrainingCollector,
)
from keyauth.service.audit import AuditKind

from synthetic import login_key_times, login_user, make_login_template, typing_events, typing_user

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"
OTHER = "S-1-5-21-1111111111-2222222222-3333333333-1002"
PRIV, PUB = generate_keypair()


def _cache(store=None, audit=None):
    cache = StationCache(store or DictByteStore(), AesGcmCipher(), IdentityKeyStore(),
                         Ed25519Verifier(), PUB, user_id=SID, station_id="ws1",
                         audit=audit or InMemoryAuditLog())
    return cache


# --- исходящая очередь -----------------------------------------------------

def test_outbox_numbers_persists_and_acks():
    store = DictByteStore()
    local = InMemoryAuditLog()
    outbox = AuditOutbox(_cache(store), max_events=20, local=local)
    for _ in range(3):
        outbox.emit(AuditKind.LOGIN_SUCCESS, sid=SID, score=0.7)
    assert [e["seq"] for e in outbox.pending(10)] == [1, 2, 3]
    assert local.count(AuditKind.LOGIN_SUCCESS) == 3
    reopened = AuditOutbox(_cache(store), max_events=20)      # после перезапуска службы
    assert reopened.size == 3
    reopened.ack(2)
    assert [e["seq"] for e in reopened.pending(10)] == [3]
    reopened.emit(AuditKind.STATION_LOCKED)
    assert reopened.pending(10)[-1]["seq"] == 4               # нумерация продолжается


def test_outbox_is_encrypted_and_has_no_forbidden_fields():
    store = DictByteStore()
    outbox = AuditOutbox(_cache(store), max_events=20)
    outbox.emit(AuditKind.LOGIN_SUCCESS, sid=SID, score=0.7)
    assert b"login_success" not in store.read("data_audit_outbox.blob")
    with pytest.raises(ValueError):
        outbox.emit(AuditKind.LOGIN_SUCCESS, password="x")


def test_outbox_overflow_drops_oldest_and_reports_once():
    outbox = AuditOutbox(_cache(), max_events=10)
    for _ in range(25):
        outbox.emit(AuditKind.LOGIN_SUCCESS)
    events = outbox.pending(100)
    assert len(events) == 10 and outbox.dropped >= 15
    assert sum(1 for e in events if e["kind"] == "outbox_overflow") == 1


def test_outbox_survives_corruption():
    store = DictByteStore()
    audit = AuditOutbox(_cache(store), max_events=20)
    audit.emit(AuditKind.LOGIN_SUCCESS)
    raw = bytearray(store.read("data_audit_outbox.blob"))
    raw[-1] ^= 1
    store.write("data_audit_outbox.blob", bytes(raw))
    cache = _cache(store)
    fresh = AuditOutbox(cache, max_events=20)
    cache._audit = fresh                       # журнал кэша — сама очередь
    assert fresh.size == 0 or fresh.pending(10)[0]["kind"] == "cache_integrity"


# --- период обучения -------------------------------------------------------

def test_training_collector_collects_and_persists():
    rng = np.random.default_rng(50)
    policy = Policy(training_window_count=20)
    store = DictByteStore()
    audit = InMemoryAuditLog()
    collector = TrainingCollector(_cache(store), policy, FeatureConfig(), audit, persist_every=5)
    profile = typing_user(rng)
    collector.add_events(typing_events(rng, profile, 120))
    assert 0 < collector.collected < 20
    collector.persist()
    again = TrainingCollector(_cache(store), policy, FeatureConfig(), audit)
    assert again.collected == collector.collected               # переживает перезапуск
    again.add_events(typing_events(rng, profile, 400))
    assert again.complete and audit.count(AuditKind.TRAINING_COMPLETE) == 1
    window = again.windows()[0]
    assert all(isinstance(v, list) and len(v) == 2 for v in window.values())
    again.clear()
    assert TrainingCollector(_cache(store), policy, FeatureConfig(), audit).collected == 0


def test_training_skips_injected_windows():
    rng = np.random.default_rng(51)
    collector = TrainingCollector(_cache(), Policy(), FeatureConfig(), InMemoryAuditLog())
    collector.add_events(typing_events(rng, typing_user(rng), 300, injected=True))
    assert collector.collected == 0


# --- буфер адаптации -------------------------------------------------------

def test_adaptation_buffer_clean_and_dirty_sessions():
    cache = _cache()
    buf = AdaptationBuffer(cache, Policy(), {"login": 3, "continuous": None})
    buf.add_login([0.1, 0.2, 0.3], 0.8)
    buf.add_window({"H.SPACE": (0.1, 3)}, 0.8)                  # шаблона непрерывного режима нет
    buf.end_session()
    assert buf.pending() == {"login": (3, [[0.1, 0.2, 0.3]])}
    tap = IncidentTap(InMemoryAuditLog(), buf.mark_dirty)
    buf.add_login([0.4, 0.5, 0.6], 0.8)
    tap.emit(AuditKind.CONTINUOUS_BLOCK)                        # инцидент в сеансе
    buf.add_login([0.7, 0.8, 0.9], 0.8)
    buf.end_session()
    assert buf.pending()["login"][1] == [[0.1, 0.2, 0.3]]       # векторы сеанса отброшены
    buf.clear("login")
    assert buf.pending() == {}


def test_adaptation_buffer_respects_policy():
    buf = AdaptationBuffer(_cache(), Policy(adaptation_enabled=False), {"login": 1})
    buf.add_login([0.1], 0.9)
    buf.end_session()
    assert buf.pending() == {}


# --- вход: владелец учётной записи, отказы ---------------------------------

def _verifier(rng, sids):
    profile = login_user(rng)
    tmpl = make_login_template(rng, profile, user=SID)
    audit = InMemoryAuditLog()
    session = FakeSessionController({"alice": "pw", "bob": "pw2"}, sids)
    policy = Policy()
    guard = RecentVectorsGuard(tmpl.feature_mad, policy.recent_vectors_count,
                               policy.recent_vectors_min_distance)
    accepted = []
    v = LoginVerifier(TemplateScorer(tmpl), policy, FeatureConfig(), guard,
                      Reactor(session, audit), audit, session.verify_windows_password,
                      resolve_sid=session.account_sid,
                      on_accepted=lambda vec, s: accepted.append((vec, s)))
    return v, audit, profile, accepted


def test_valid_password_of_other_account_is_rejected():
    rng = np.random.default_rng(52)
    v, audit, profile, _ = _verifier(rng, {"alice": SID, "bob": OTHER})
    assert v.attempt("bob", "pw2", login_key_times(rng, profile)) is LoginDecision.ACCOUNT_MISMATCH
    assert audit.count(AuditKind.ACCOUNT_MISMATCH) == 1


def test_accepted_vectors_go_to_adaptation_only_above_score():
    rng = np.random.default_rng(53)
    v, audit, profile, accepted = _verifier(rng, {"alice": SID})
    results = [v.attempt("alice", "pw", login_key_times(rng, profile)) for _ in range(10)]
    n_accept = results.count(LoginDecision.ACCEPT)
    assert n_accept > 0 and len(accepted) <= n_accept
    assert all(score >= Policy().adaptation_min_score for _, score in accepted)
    events = [e for e in audit.events if e.kind is AuditKind.LOGIN_SUCCESS]
    assert all(e.fields["sid"] == SID and "user" not in e.fields for e in events)


def test_fail_open_and_fail_closed_verifiers():
    audit = InMemoryAuditLog()
    session = FakeSessionController({"alice": "pw"}, {"alice": SID})
    open_v = FailOpenVerifier(SID, audit, session.verify_windows_password,
                              session.account_sid, "template_unavailable")
    assert open_v.attempt("alice", "bad") is LoginDecision.WRONG_PASSWORD
    assert open_v.attempt("alice", "pw") is LoginDecision.ACCEPT
    assert audit.count(AuditKind.FAIL_OPEN) == 1
    closed = FailClosedVerifier(SID, audit, Reactor(session, audit), "policy_corrupt")
    assert closed.attempt("alice", "pw") is LoginDecision.UNAVAILABLE
    assert "logoff_session" in session.actions and audit.count(AuditKind.FAIL_CLOSED) == 1


def test_server_public_key_in_station_config():
    import base64
    from keyauth.config import ServerLinkConfig
    link = ServerLinkConfig(server_public_key=base64.b64encode(PUB).decode())
    assert link.public_key_bytes() == PUB
    with pytest.raises(ValueError):
        ServerLinkConfig(server_public_key="bm90LWEta2V5")
    with pytest.raises(ValueError):
        ServerLinkConfig().public_key_bytes()
