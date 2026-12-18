"""Срок хранения журнала: очистка по сроку, архив, контрольная точка, якоря."""
import json
import os
import stat
import time

import pytest

from server_helpers import make_ctx

from keyauth.server.retention import RetentionScheduler, verify_archive

DAY = 86400
FUTURE = 400 * DAY            # больше срока по умолчанию (365 дней)


def _ctx(tmp_path, events=5):
    ctx = make_ctx(archive_dir=str(tmp_path / "archive"))
    for i in range(events):
        ctx.audit.append(source="station", kind="login_success", station_id="ws1",
                         station_seq=i + 1, details={"score": 0.7})
    return ctx


def _archives(ctx):
    return sorted(f for f in os.listdir(ctx.retention.archive_dir) if f.startswith("audit_"))


def test_default_retention_is_365_days():
    from keyauth.server.config import ServerConfig
    assert ServerConfig().audit_retention_days == 365
    with pytest.raises(ValueError):
        ServerConfig(audit_retention_days=0)


def test_nothing_purged_within_retention(tmp_path):
    ctx = _ctx(tmp_path)
    result = ctx.retention.purge()
    assert result.purged == 0 and not result.refused
    assert ctx.audit.checkpoint() is None


def test_purge_archives_deletes_and_keeps_chain_valid(tmp_path):
    ctx = _ctx(tmp_path)
    total = ctx.audit.count()
    result = ctx.retention.purge(now=time.time() + FUTURE)
    assert result.purged == total and (result.first_seq, result.last_seq) == (1, total)
    cp = ctx.audit.checkpoint()
    assert cp["seq"] == total and cp["archive"] == result.archive
    status = ctx.audit.verify_chain()
    assert status.ok and status.start_seq == total + 1
    # после очистки в журнале — событие о ней, и цепочка продолжается
    rows = ctx.audit.query({"kind": "audit_purged"})
    assert rows[0]["seq"] == total + 1 and rows[0]["details"]["count"] == total
    ctx.audit.append(source="server", kind="after_purge")
    assert ctx.audit.verify_chain().ok


def test_only_prefix_older_than_retention_is_removed(tmp_path):
    ctx = _ctx(tmp_path)
    time.sleep(0.01)
    keep_from = ctx.audit.append(source="server", kind="fresh")
    received = ctx.db.one("SELECT received_at FROM audit_log WHERE seq = ?",
                          (keep_from,))["received_at"]
    # граница срока проходит ровно по времени приёма записи keep_from
    result = ctx.retention.purge(now=received + 365 * DAY)
    assert (result.first_seq, result.last_seq) == (1, keep_from - 1)
    assert ctx.audit.query({"kind": "fresh"})[0]["seq"] == keep_from
    assert ctx.audit.verify_chain().ok


def test_archive_is_signed_verifiable_and_private(tmp_path):
    ctx = _ctx(tmp_path)
    ctx.retention.purge(now=time.time() + FUTURE)
    name = _archives(ctx)[0]
    path = os.path.join(ctx.retention.archive_dir, name)
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    status = verify_archive(path, ctx.keys.public_key(), ctx.keys.subkey("log-mac"))
    assert status.ok and status.records == 6
    content = open(path, "rb").read()
    assert b"score" not in content                 # детали остаются зашифрованными


@pytest.mark.parametrize("tamper", ["record", "drop", "signature"])
def test_tampered_archive_detected(tmp_path, tamper):
    ctx = _ctx(tmp_path)
    ctx.retention.purge(now=time.time() + FUTURE)
    path = os.path.join(ctx.retention.archive_dir, _archives(ctx)[0])
    lines = open(path, "rb").read().rstrip(b"\n").split(b"\n")
    if tamper == "record":
        rec = json.loads(lines[2])
        rec["kind"] = "login_ritm_fail"
        lines[2] = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()
    elif tamper == "drop":
        del lines[2]
    else:
        foot = json.loads(lines[-1])
        foot["signature"] = foot["signature"][:-4] + "AAA="
        lines[-1] = json.dumps(foot).encode()
    with open(path, "wb") as fh:
        fh.write(b"\n".join(lines) + b"\n")
    assert not verify_archive(path, ctx.keys.public_key(), ctx.keys.subkey("log-mac")).ok


def test_forged_checkpoint_detected(tmp_path):
    ctx = _ctx(tmp_path)
    ctx.retention.purge(now=time.time() + FUTURE)
    # попытка «спрятать» записи: сдвинуть контрольную точку дальше
    ctx.db.execute("UPDATE audit_checkpoint SET seq = seq + 1")
    status = ctx.audit.verify_chain()
    assert not status.ok and status.reason == "checkpoint_signature"


def test_deleting_old_records_without_procedure_detected(tmp_path):
    ctx = _ctx(tmp_path)
    ctx.db.execute("DELETE FROM audit_log WHERE seq <= 2")
    status = ctx.audit.verify_chain()
    assert not status.ok and status.reason == "gap"


def test_purge_refused_when_chain_broken(tmp_path):
    ctx = _ctx(tmp_path)
    ctx.db.execute("UPDATE audit_log SET kind = 'forged' WHERE seq = 3")
    result = ctx.retention.purge(now=time.time() + FUTURE)
    assert result.refused and result.purged == 0
    assert ctx.audit.checkpoint() is None
    assert ctx.audit.count({"kind": "audit_purge_refused"}) == 1


def test_tail_truncation_detected_by_anchor(tmp_path):
    ctx = _ctx(tmp_path)
    assert ctx.retention.check_tail().reason == "no_anchor"
    ctx.retention.anchor_head()
    assert ctx.retention.check_tail().ok
    ctx.audit.append(source="server", kind="later")
    assert ctx.retention.check_tail().ok              # журнал вырос — нормально
    last = ctx.audit.head()[0]
    ctx.db.execute("DELETE FROM audit_log WHERE seq >= ?", (last - 1,))
    tail = ctx.retention.check_tail()
    assert not tail.ok and tail.reason == "truncated"
    assert ctx.audit.verify_chain().ok                # цепочка сама усечения не видит


def test_forged_anchor_signature_detected(tmp_path):
    ctx = _ctx(tmp_path)
    name = ctx.retention.anchor_head()
    path = os.path.join(ctx.retention.archive_dir, name)
    data = json.loads(open(path).read())
    data["seq"] = 1
    open(path, "w").write(json.dumps(data))
    assert ctx.retention.check_tail().reason == "anchor_signature"


def test_repeated_purges_chain_archives(tmp_path):
    ctx = _ctx(tmp_path)
    ctx.retention.purge(now=time.time() + FUTURE)
    for i in range(3):
        ctx.audit.append(source="server", kind="more", details={"i": i})
    ctx.retention.purge(now=time.time() + 2 * FUTURE)
    archives = _archives(ctx)
    assert len(archives) == 2
    for name in archives:
        assert verify_archive(os.path.join(ctx.retention.archive_dir, name),
                              ctx.keys.public_key(), ctx.keys.subkey("log-mac")).ok
    assert ctx.audit.verify_chain().ok and ctx.retention.check_tail().ok


def test_scheduler_runs_purge(tmp_path):
    ctx = _ctx(tmp_path)
    calls = []
    ctx.retention.purge = lambda **kw: calls.append(1)
    sched = RetentionScheduler(ctx.retention, 3600)
    sched.start()
    deadline = time.time() + 5
    while not calls and time.time() < deadline:
        time.sleep(0.01)
    sched.stop()
    sched.join(timeout=2)
    assert calls


def test_panel_purge_and_anchor_buttons(tmp_path):
    import re
    from fastapi.testclient import TestClient
    from keyauth.server.panel.app import create_panel_app
    ctx = _ctx(tmp_path)
    app = create_panel_app(ctx)
    ctx.repos.admins.add("root", app.state.hasher.hash("correct horse battery"), "admin")
    ctx.repos.admins.add("viewer", app.state.hasher.hash("correct horse battery"), "auditor")
    origin = {"Origin": "http://testserver"}
    c = TestClient(app)
    login_page = c.get("/login").text
    login_csrf = re.search(r'name="csrf_token" value="([^"]+)"', login_page).group(1)
    c.post("/login", data={"username": "root", "password": "correct horse battery",
                            "csrf_token": login_csrf}, headers=origin)
    page = c.get("/audit").text
    assert "365 дн." in page
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    assert c.post("/audit/anchor", data={"csrf_token": token}, headers=origin).status_code == 200
    assert c.post("/audit/purge", data={"csrf_token": token}, headers=origin).status_code == 200
    verify = c.get("/audit/verify", headers={"HX-Request": "true"}).text
    assert "цепочка цела" in verify and "совпадает" in verify
    v = TestClient(app)
    v_page = v.get("/login").text
    v_csrf = re.search(r'name="csrf_token" value="([^"]+)"', v_page).group(1)
    v.post("/login", data={"username": "viewer", "password": "correct horse battery",
                            "csrf_token": v_csrf}, headers=origin)
    vt = re.search(r'name="csrf_token" value="([^"]+)"', v.get("/audit").text).group(1)
    assert v.post("/audit/purge", data={"csrf_token": vt}, headers=origin).status_code == 403
