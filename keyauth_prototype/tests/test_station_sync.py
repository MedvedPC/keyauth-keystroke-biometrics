"""Станция: правило доступности сервера, восстановление кэша, обновления."""
import pytest

from server_helpers import (
    SID_A, TestClientTransport, login_samples, make_ctx, provision, rng, station_cache,
    station_client, station_config,
)
from synthetic import login_user

from keyauth.config import Config
from keyauth.crypto.artifacts import issue_policy
from keyauth.crypto.ed25519 import Ed25519Signer, generate_keypair
from keyauth.model import Policy
from keyauth.service import DictByteStore, InMemoryAuditLog, StartupMode, SyncManager
from keyauth.service.audit import AuditKind


def _world(seed=40, enrolled=True):
    ctx = make_ctx()
    provision(ctx)
    if enrolled:
        r = rng(seed)
        ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, login_user(r)))
    transport = TestClientTransport(station_client(ctx), "ws1")
    store = DictByteStore()
    audit = InMemoryAuditLog()
    cache = station_cache(ctx, store=store, audit=audit)
    sync = SyncManager(cache, transport, audit, SID_A, station_config())
    return ctx, transport, store, cache, audit, sync


def _corrupt(store, name):
    raw = bytearray(store.read(name))
    raw[-1] ^= 0x01
    store.write(name, bytes(raw))


def test_fresh_station_downloads_policy_and_template():
    _, _, _, cache, audit, sync = _world()
    result = sync.startup()
    assert result.mode is StartupMode.NORMAL
    assert cache.load_template("login").version == 1
    assert audit.count(AuditKind.POLICY_UPDATED) == 1
    assert audit.count(AuditKind.TEMPLATE_UPDATED) == 1


def test_not_enrolled_when_server_has_no_template():
    _, _, _, _, _, sync = _world(enrolled=False)
    assert sync.startup().mode is StartupMode.NOT_ENROLLED


def test_intact_cache_works_without_server():
    _, transport, _, _, audit, sync = _world()
    sync.startup()
    transport.down = True
    assert sync.startup().mode is StartupMode.NORMAL          # проверка от сервера не зависит
    assert sync.refresh() is False
    assert sync.refresh() is False
    assert audit.count(AuditKind.SERVER_UNAVAILABLE) == 1     # фиксируется один раз


def test_corrupt_template_recovered_from_server():
    _, _, store, cache, audit, sync = _world()
    sync.startup()
    _corrupt(store, "login.art")
    assert sync.startup().mode is StartupMode.NORMAL
    assert audit.count(AuditKind.CACHE_INTEGRITY) == 1
    assert cache.load_template("login").version == 1


@pytest.mark.parametrize("fail_closed,expected", [(True, StartupMode.FAIL_CLOSED),
                                                  (False, StartupMode.FAIL_OPEN)])
def test_corrupt_template_with_server_down(fail_closed, expected):
    ctx, transport, store, _, audit, sync = _world()
    if not fail_closed:
        ctx.issuing.issue_policy({"fail_closed_on_corrupt_cache": False}, "root")
    sync.startup()
    _corrupt(store, "login.art")
    transport.down = True
    result = sync.startup()
    assert result.mode is expected
    kind = AuditKind.FAIL_CLOSED if fail_closed else AuditKind.FAIL_OPEN
    assert audit.count(kind) == 1


@pytest.mark.parametrize("local,expected", [(True, StartupMode.FAIL_CLOSED),
                                            (False, StartupMode.FAIL_OPEN)])
def test_corrupt_policy_with_server_down_uses_local_setting(local, expected):
    ctx, transport, store, cache, audit, _ = _world()
    sync = SyncManager(cache, transport, audit, SID_A,
                       Config(fail_closed_without_policy=local))
    sync.startup()
    _corrupt(store, "policy.art")
    transport.down = True
    assert sync.startup().mode is expected


def test_refresh_picks_up_new_versions():
    ctx, _, _, cache, audit, sync = _world()
    sync.startup()
    assert sync.refresh() is False
    ctx.issuing.issue_policy({"login_threshold": 0.55}, "root")
    assert sync.refresh() is True
    assert cache.load_policy().version == 2


def test_refresh_rejects_foreign_signature():
    ctx, transport, _, cache, audit, sync = _world()
    sync.startup()
    priv, _ = generate_keypair()
    forged = issue_policy(Policy(version=9, login_threshold=0.01), Ed25519Signer(), priv)
    transport.get_policy = lambda have: forged
    assert sync.refresh() is False
    assert audit.count(AuditKind.UPDATE_REJECTED) == 1
    assert cache.load_policy().version == 1
