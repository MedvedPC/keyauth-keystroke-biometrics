"""Кэш станции: подпись, привязка, откат, целостность, недавние векторы."""
import struct

import numpy as np
import pytest

from keyauth.crypto.aes_gcm import AesGcmCipher
from keyauth.crypto.artifacts import issue_policy, issue_template
from keyauth.crypto.ed25519 import Ed25519Signer, Ed25519Verifier, generate_keypair
from keyauth.crypto.errors import IntegrityError
from keyauth.model import Policy
from keyauth.service import AuditKind, DictByteStore, InMemoryAuditLog, StationCache

from synthetic import login_user, make_login_template
from keyauth.platform_.fakes import IdentityKeyStore

PRIV, PUB = generate_keypair()
SIGNER = Ed25519Signer()


def _cache(store=None, audit=None, user="S-1-5-21-1111111111-2222222222-3333333333-1001", station="ws1"):
    return StationCache(store or DictByteStore(), AesGcmCipher(), IdentityKeyStore(),
                        Ed25519Verifier(), PUB, user_id=user, station_id=station,
                        audit=audit or InMemoryAuditLog())


def _template(rng, version=1, user="S-1-5-21-1111111111-2222222222-3333333333-1001", station="ws1"):
    t = make_login_template(rng, login_user(rng), user=user, station=station)
    t.version = version
    return t


def test_template_roundtrip():
    rng = np.random.default_rng(80)
    cache = _cache()
    t = _template(rng)
    cache.save_template(issue_template(t, SIGNER, PRIV), "login")
    loaded = cache.load_template("login")
    assert loaded is not None and loaded.feature_order == t.feature_order


def test_cache_key_persists():
    store = DictByteStore()
    rng = np.random.default_rng(81)
    _cache(store).save_template(issue_template(_template(rng), SIGNER, PRIV), "login")
    key_blob = store.read("cache.key")
    assert key_blob is not None
    # Новый объект кэша читает тот же ключ и расшифровывает.
    assert _cache(store).load_template("login") is not None


def test_rollback_rejected():
    rng = np.random.default_rng(82)
    cache = _cache()
    cache.save_template(issue_template(_template(rng, version=2), SIGNER, PRIV), "login")
    with pytest.raises(Exception):
        cache.save_template(issue_template(_template(rng, version=1), SIGNER, PRIV), "login")


def test_wrong_station_binding_rejected():
    rng = np.random.default_rng(83)
    cache = _cache(station="ws1")
    other = issue_template(_template(rng, station="ws2"), SIGNER, PRIV)
    with pytest.raises(Exception):
        cache.save_template(other, "login")


def test_tampered_cache_raises_and_audits():
    rng = np.random.default_rng(84)
    store, audit = DictByteStore(), InMemoryAuditLog()
    cache = _cache(store, audit)
    cache.save_template(issue_template(_template(rng), SIGNER, PRIV), "login")
    blob = bytearray(store.read("login.art"))
    blob[-1] ^= 1                                 # порча шифртекста
    store.write("login.art", bytes(blob))
    with pytest.raises(IntegrityError):
        cache.load_template("login")
    assert audit.count(AuditKind.CACHE_INTEGRITY) == 1


def test_policy_roundtrip_and_rollback():
    cache = _cache()
    import dataclasses
    cache.save_policy(issue_policy(dataclasses.replace(Policy(), version=3), SIGNER, PRIV))
    assert cache.load_policy().version == 3
    with pytest.raises(Exception):
        cache.save_policy(issue_policy(dataclasses.replace(Policy(), version=2), SIGNER, PRIV))


def test_recent_vectors_roundtrip_and_version_reset():
    cache = _cache()
    cache.save_recent("login", version=1, vectors=[[0.1, 0.2], [0.3, 0.4]])
    assert cache.load_recent("login", 1) == [[0.1, 0.2], [0.3, 0.4]]
    assert cache.load_recent("login", 2) == []    # другая версия шаблона -> набор сброшен
