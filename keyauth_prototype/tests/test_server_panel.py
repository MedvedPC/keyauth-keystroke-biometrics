"""Веб-панель: вход, ограничение попыток, роли, CSRF, Origin, заголовки,
экранирование, журнал действий администратора, основные операции."""
import re
import time

import pytest
from fastapi.testclient import TestClient

from server_helpers import SID_A, make_ctx, provision

from keyauth.server.panel.app import create_panel_app, policy_form_fields
from keyauth.server.panel.security import PasswordHasher

ORIGIN = {"Origin": "http://testserver"}
PASSWORD = "correct horse battery"


def _panel(role="admin"):
    ctx = make_ctx()
    app = create_panel_app(ctx)
    ctx.repos.admins.add("root", app.state.hasher.hash(PASSWORD), "admin")
    ctx.repos.admins.add("viewer", app.state.hasher.hash(PASSWORD), "auditor")
    return ctx, TestClient(app)


def _login(client, username="root", password=PASSWORD):
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    return client.post("/login",
                       data={"username": username, "password": password,
                             "csrf_token": token},
                       headers=ORIGIN, follow_redirects=False)


def _csrf(client, page="/stations"):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(page).text).group(1)


def _logged_in(username="root"):
    ctx, c = _panel()
    assert _login(c, username).status_code == 303
    return ctx, c


# --- пароли ----------------------------------------------------------------

def test_password_hash_format_and_verify():
    h = PasswordHasher(2 ** 14, 8, 1)
    stored = h.hash("secret password")
    assert stored.startswith("scrypt$16384$8$1$") and "secret" not in stored
    assert h.verify(stored, "secret password")
    assert not h.verify(stored, "wrong")
    assert not h.verify(None, "anything")              # фиктивная проверка
    assert h.hash("same") != h.hash("same")            # случайная соль
    assert PasswordHasher(2 ** 15, 8, 1).needs_rehash(stored)


# --- вход ------------------------------------------------------------------

def test_pages_require_login():
    _, c = _panel()
    resp = c.get("/users", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    resp = c.get("/audit/rows", headers={"HX-Request": "true"}, follow_redirects=False)
    assert resp.status_code == 401 and resp.headers["HX-Redirect"] == "/login"


def test_login_sets_hardened_cookie_and_logs():
    ctx, c = _panel()
    resp = _login(c)
    cookie = resp.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    token = resp.cookies.get("keyauth_session")
    row = ctx.db.one("SELECT token_hash FROM admin_sessions")
    assert token not in row["token_hash"]               # в БД только хеш токена
    assert ctx.audit.count({"kind": "admin_login"}) == 1


def test_wrong_password_same_message_and_throttle():
    ctx, c = _panel()
    unknown = _login(c, "nobody", "whatever-password")
    wrong = _login(c, "root", "wrong-password-123")
    assert unknown.status_code == wrong.status_code == 401
    assert "Неверное имя пользователя или пароль" in unknown.text
    for _ in range(3):
        _login(c, "root", "wrong-password-123")
    locked = _login(c, "root", PASSWORD)                 # верный пароль, но вход заблокирован
    assert locked.status_code == 429
    assert ctx.audit.count({"kind": "admin_login_failed"}) >= 3


def test_login_requires_same_origin():
    _, c = _panel()
    page = c.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    resp = c.post("/login", data={"username": "root", "password": PASSWORD,
                                   "csrf_token": token},
                  headers={"Origin": "https://evil.example"}, follow_redirects=False)
    assert resp.status_code == 403


def test_login_requires_pre_session_csrf_token():
    _, c = _panel()
    missing = c.post("/login", data={"username": "root", "password": PASSWORD},
                     headers=ORIGIN, follow_redirects=False)
    assert missing.status_code == 403
    page = c.get("/login")
    real = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    forged = c.post("/login", data={"username": "root", "password": PASSWORD,
                                     "csrf_token": real + "x"},
                    headers=ORIGIN, follow_redirects=False)
    assert forged.status_code == 403


def test_session_idle_timeout():
    ctx, c = _logged_in()
    ctx.db.execute("UPDATE admin_sessions SET last_seen = ?", (time.time() - 10_000,))
    assert c.get("/", follow_redirects=False).status_code == 303


def test_logout_destroys_session():
    ctx, c = _logged_in()
    c.post("/logout", data={"csrf_token": _csrf(c, "/")}, headers=ORIGIN)
    assert ctx.db.one("SELECT COUNT(*) AS n FROM admin_sessions")["n"] == 0


# --- роли, CSRF, заголовки -------------------------------------------------

def test_auditor_sees_only_journal():
    _, c = _panel()
    _login(c, "viewer")
    assert c.get("/audit").status_code == 200
    assert c.get("/audit/verify").status_code == 200
    for path in ("/users", "/stations", "/policy", "/requests", "/admins"):
        assert c.get(path).status_code == 403


def test_csrf_token_required():
    ctx, c = _logged_in()
    data = {"station_id": "ws1", "fingerprint": "ab" * 32}
    assert c.post("/stations", data=data, headers=ORIGIN).status_code == 403
    assert c.post("/stations", data={**data, "csrf_token": "forged"},
                  headers=ORIGIN).status_code == 403
    ok = c.post("/stations", data={**data, "csrf_token": _csrf(c)}, headers=ORIGIN)
    assert ok.status_code == 200 and ctx.repos.stations.get("ws1") is not None
    # токен в заголовке (запросы HTMX)
    resp = c.post("/stations/ws1/enabled", data={"value": "0"},
                  headers={**ORIGIN, "X-CSRF-Token": _csrf(c)})
    assert resp.status_code == 200 and not ctx.repos.stations.get("ws1")["enabled"]


def test_foreign_origin_rejected_even_with_token():
    _, c = _logged_in()
    token = _csrf(c)
    resp = c.post("/stations", data={"station_id": "ws1", "fingerprint": "ab" * 32,
                                     "csrf_token": token},
                  headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403


def test_security_headers():
    _, c = _panel()
    resp = c.get("/login")
    csp = resp.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"


def test_output_is_escaped():
    ctx, c = _logged_in()
    c.post("/users", data={"sid": SID_A, "display_name": "<script>alert(1)</script>",
                           "csrf_token": _csrf(c)}, headers=ORIGIN)
    page = c.get("/users").text
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page


# --- операции администратора -----------------------------------------------

def test_user_management_is_logged():
    ctx, c = _logged_in()
    token = _csrf(c)
    c.post("/stations", data={"station_id": "ws1", "fingerprint": "ab" * 32,
                              "csrf_token": token}, headers=ORIGIN)
    assert c.post("/users", data={"sid": "alice", "csrf_token": token},
                  headers=ORIGIN).status_code == 422
    c.post("/users", data={"sid": SID_A, "display_name": "Алиса", "csrf_token": token},
           headers=ORIGIN)
    c.post(f"/users/{SID_A}/bind", data={"station_id": "ws1", "enroll_allowed": "1",
                                         "csrf_token": token}, headers=ORIGIN)
    assert ctx.repos.users.binding(SID_A, "ws1")["enroll_allowed"] == 1
    assert c.get(f"/users/{SID_A}").status_code == 200
    bad = c.post(f"/users/{SID_A}/delete", data={"confirm": "no", "csrf_token": token},
                 headers=ORIGIN)
    assert bad.status_code == 422 and ctx.repos.users.get(SID_A) is not None
    c.post(f"/users/{SID_A}/delete", data={"confirm": SID_A, "csrf_token": token},
           headers=ORIGIN)
    assert ctx.repos.users.get(SID_A) is None
    kinds = {r["kind"] for r in ctx.audit.query({"source": "admin"}, limit=50)}
    assert {"station_added", "user_added", "user_bound", "user_deleted"} <= kinds
    assert ctx.audit.verify_chain().ok


def _policy_form(ctx, **overrides):
    policy, _ = ctx.issuing.current_policy()
    data = {}
    for f in policy_form_fields(policy):
        value = f["value"]
        data[f["name"]] = ("true" if value else "false") if isinstance(value, bool) else str(value)
    data.update(overrides)
    return data


def test_policy_form_issues_signed_version():
    ctx, c = _logged_in()
    token = _csrf(c, "/policy")
    resp = c.post("/policy", data={**_policy_form(ctx, login_threshold="0.55"),
                                   "csrf_token": token}, headers=ORIGIN)
    assert resp.status_code == 200
    policy, _ = ctx.issuing.current_policy()
    assert policy.version == 2 and policy.login_threshold == 0.55
    bad = c.post("/policy", data={**_policy_form(ctx, confidence_decay="1.5"),
                                  "csrf_token": token}, headers=ORIGIN)
    assert bad.status_code == 422 and ctx.issuing.current_policy()[0].version == 2
    bad = c.post("/policy", data={**_policy_form(ctx, login_method="cosine"),
                                  "csrf_token": token}, headers=ORIGIN)
    assert bad.status_code == 422


def test_reenrollment_approval_in_panel():
    ctx, c = _logged_in()
    provision(ctx)
    req_id, _ = ctx.issuing.request_reenrollment("ws1", SID_A, "login")
    assert SID_A in c.get("/requests").text
    c.post(f"/requests/{req_id}/decision", data={"decision": "approve",
                                                 "csrf_token": _csrf(c, "/requests")},
           headers=ORIGIN)
    assert ctx.repos.reenroll.get(req_id)["status"] == "approved"
    assert ctx.audit.count({"kind": "reenroll_approved"}) == 1


def test_admin_cannot_disable_self_or_last_admin():
    ctx, c = _logged_in()
    token = _csrf(c, "/admins")
    resp = c.post("/admins/root/enabled", data={"value": "0", "csrf_token": token},
                  headers=ORIGIN)
    assert resp.status_code == 409
    weak = c.post("/admins", data={"username": "ops", "role": "auditor", "password": "short",
                                   "csrf_token": token}, headers=ORIGIN)
    assert weak.status_code == 422


def test_audit_rows_and_chain_check_via_htmx():
    ctx, c = _logged_in()
    rows = c.get("/audit/rows?source=admin", headers={"HX-Request": "true"})
    assert rows.status_code == 200 and "admin_login" in rows.text
    status = c.get("/audit/verify", headers={"HX-Request": "true"})
    assert "цепочка цела" in status.text


@pytest.mark.parametrize("path", ["/static/htmx-2.0.4.min.js", "/static/panel.css"])
def test_static_assets_served_locally(path):
    _, c = _panel()
    assert c.get(path).status_code == 200
