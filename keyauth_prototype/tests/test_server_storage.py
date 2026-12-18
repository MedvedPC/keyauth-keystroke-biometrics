"""Сервер: связка ключей, БД, шифрование записей, журнал с цепочкой HMAC."""
import json
import os
import stat

import pytest

from server_helpers import SID_A, make_ctx, provision

from keyauth.crypto.errors import FormatError, IntegrityError
from keyauth.server.db import SCHEMA_VERSION, Database
from keyauth.server.keys import Keyring
from keyauth.server.sealing import Sealer

PASS = "correct horse battery staple"
FAST = {"n": 2 ** 14, "r": 8, "p": 1}


# --- связка ключей ---------------------------------------------------------

def test_keyring_roundtrip_and_file_mode(tmp_path):
    kr = Keyring.generate()
    path = str(tmp_path / "keyring.json")
    kr.save(path, PASS, FAST)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    loaded = Keyring.load(path, PASS)
    assert loaded.public_key() == kr.public_key()
    assert loaded.subkey("template") == kr.subkey("template")
    raw = open(path, "rb").read()
    assert kr.signing_key() not in raw           # закрытый ключ не лежит открыто


def test_keyring_does_not_overwrite_existing(tmp_path):
    path = str(tmp_path / "k.json")
    Keyring.generate().save(path, PASS, FAST)
    with pytest.raises(FileExistsError):
        Keyring.generate().save(path, PASS, FAST)


def test_keyring_wrong_passphrase_and_tampered_header():
    raw = Keyring.generate().dump(PASS, FAST)
    with pytest.raises(IntegrityError):
        Keyring.load_bytes(raw, "wrong passphrase!!")
    obj = json.loads(raw)
    obj["header"]["r"] = 9                       # подмена параметров KDF ломает тег
    with pytest.raises(IntegrityError):
        Keyring.load_bytes(json.dumps(obj).encode(), PASS)
    obj["header"]["n"] = 2 ** 30                 # недопустимые параметры не выполняются
    with pytest.raises(FormatError):
        Keyring.load_bytes(json.dumps(obj).encode(), PASS)


def test_keyring_rejects_short_passphrase():
    with pytest.raises(ValueError):
        Keyring.generate().dump("short", FAST)


def test_subkeys_are_separated_by_purpose():
    kr = Keyring.generate()
    keys = {kr.subkey(p) for p in ("template", "pool", "log-enc", "log-mac")}
    assert len(keys) == 4
    with pytest.raises(ValueError):
        kr.subkey("other")


# --- БД и шифрование записей -----------------------------------------------

def test_migrations_set_user_version(tmp_path):
    path = str(tmp_path / "s.db")
    db = Database(path)
    assert db.one("PRAGMA user_version")[0] == SCHEMA_VERSION
    db.close()
    Database(path).close()                       # повторное открытие без повторной миграции
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_sealer_binds_record_to_row():
    sealer = Sealer(os.urandom(32))
    blob = sealer.seal(b"data", "template", SID_A, "ws1", "login", 1)
    assert sealer.open(blob, "template", SID_A, "ws1", "login", 1) == b"data"
    with pytest.raises(IntegrityError):
        sealer.open(blob, "template", SID_A, "ws1", "login", 2)


def test_parameterized_queries_resist_injection():
    ctx = make_ctx()
    evil = "ws1'; DROP TABLE stations; --"
    assert ctx.repos.stations.get(evil) is None
    assert ctx.repos.stations.list() == []      # таблица на месте


def test_db_tampering_with_template_is_detected():
    from synthetic import login_user
    from server_helpers import login_samples, rng
    ctx = make_ctx()
    provision(ctx)
    r = rng(1)
    ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, login_user(r)))
    row = ctx.repos.templates.latest(SID_A, "ws1", "login")
    ctx.db.execute("UPDATE templates SET version = 7 WHERE sid = ?", (SID_A,))
    with pytest.raises(RuntimeError):
        ctx.issuing.latest_template(SID_A, "ws1", "login")
    assert row is not None


# --- журнал ----------------------------------------------------------------

def _log_with_events(n=5):
    ctx = make_ctx()
    for i in range(n):
        ctx.audit.append(source="station", kind="login_success", station_id="ws1",
                         sid=SID_A, station_seq=i + 1, details={"score": 0.7})
    return ctx


def test_audit_chain_ok_and_details_encrypted():
    ctx = _log_with_events()
    status = ctx.audit.verify_chain()
    assert status.ok and status.checked == 6     # + policy_issued при создании
    raw = ctx.db.one("SELECT details FROM audit_log WHERE kind = 'login_success'")["details"]
    assert b"score" not in bytes(raw)
    assert ctx.audit.query({"kind": "login_success"}, limit=1)[0]["details"] == {"score": 0.7}


@pytest.mark.parametrize("tamper", [
    "UPDATE audit_log SET kind = 'login_ritm_fail' WHERE seq = 3",
    "UPDATE audit_log SET sid = NULL WHERE seq = 3",
    "DELETE FROM audit_log WHERE seq = 3",
    "UPDATE audit_log SET at = at + 1 WHERE seq = 4",
])
def test_audit_chain_detects_tampering(tamper):
    ctx = _log_with_events()
    ctx.db.execute(tamper)
    status = ctx.audit.verify_chain()
    assert not status.ok and status.first_bad_seq in (3, 4)


def test_audit_rejects_forbidden_and_nested_fields():
    ctx = make_ctx()
    for details in ({"password": "x"}, {"Keys": [1, 2]}, {"nested": {"a": 1}},
                    {"long": "x" * 1000}):
        with pytest.raises(ValueError):
            ctx.audit.append(source="station", kind="login_success", details=details)


def test_audit_filters_use_static_query():
    ctx = _log_with_events(3)
    ctx.audit.append(source="admin", kind="admin_login", actor="root")
    assert ctx.audit.count({"source": "admin"}) == 1
    assert ctx.audit.count({"sid": SID_A}) == 3
    assert ctx.audit.count({"kind": "x' OR '1'='1"}) == 0
