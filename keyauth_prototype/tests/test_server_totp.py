"""TOTP администраторов: алгоритм (RFC 6238), подключение, двухэтапный вход,
защита от повторного кода, сброс, хранение секрета."""
import re
import time

import pytest
from fastapi.testclient import TestClient

from server_helpers import make_ctx

from keyauth.server.panel import totp
from keyauth.server.panel.app import create_panel_app

ORIGIN = {"Origin": "http://testserver"}
PASSWORD = "correct horse battery"
RFC_SECRET = b"12345678901234567890"


# --- алгоритм --------------------------------------------------------------

@pytest.mark.parametrize("t,expected", [
    (59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
    (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130"),
])
def test_rfc6238_sha1_vectors(t, expected):
    assert totp.totp(RFC_SECRET, t, digits=8) == expected


def test_verify_window_and_replay():
    secret = totp.generate_secret()
    now = 1_700_000_000
    code = totp.totp(secret, now)
    step = totp.verify(secret, code, now, last_step=0)
    assert step == totp.time_step(now)
    assert totp.verify(secret, code, now, last_step=step) is None          # повтор
    assert totp.verify(secret, code, now + 30, 0, window=1) is not None    # дрейф часов
    assert totp.verify(secret, code, now + 90, 0, window=1) is None
    for bad in ("", "12345", "1234567", "abcdef", None):
        assert totp.verify(secret, bad, now, 0) is None


def test_provisioning_uri_and_qr():
    uri = totp.provisioning_uri(RFC_SECRET, "root", "keyauth")
    assert uri.startswith("otpauth://totp/keyauth%3Aroot?")
    assert "secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" in uri and "issuer=keyauth" in uri
    svg = totp.qr_svg(uri)
    assert svg.startswith(b"<svg") and b"<script" not in svg and b"style=" not in svg


# --- панель ----------------------------------------------------------------

def _panel():
    ctx = make_ctx(totp_required=True)
    app = create_panel_app(ctx)
    ctx.repos.admins.add("root", app.state.hasher.hash(PASSWORD), "admin")
    ctx.repos.admins.add("second", app.state.hasher.hash(PASSWORD), "admin")
    return ctx, TestClient(app)


def _password(client, username="root"):
    page = client.get("/login")
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
    return client.post("/login",
                       data={"username": username, "password": PASSWORD,
                             "csrf_token": token},
                       headers=ORIGIN, follow_redirects=False)


def _csrf(client, page):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(page).text).group(1)


def _key(client):
    page = client.get("/account/totp").text
    groups = re.search(r'class="totp-key mono">(.*?)</p>', page, re.S).group(1)
    key = "".join(re.findall(r"<span>([A-Z2-7]+)</span>", groups))
    import base64
    return base64.b32decode(key + "=" * (-len(key) % 8))


def _enroll(client, username="root"):
    assert _password(client, username).headers["location"] == "/account/totp"
    secret = _key(client)
    resp = client.post("/account/totp/confirm",
                       data={"code": totp.totp(secret, time.time()),
                             "csrf_token": _csrf(client, "/account/totp")},
                       headers=ORIGIN, follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/"
    return secret


def test_first_login_requires_enrollment():
    ctx, c = _panel()
    assert _password(c).headers["location"] == "/account/totp"
    # до подключения закрыты все разделы, кроме страницы подключения
    resp = c.get("/users", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/account/totp"
    page = c.get("/account/totp")
    assert page.status_code == 200 and "Пользователи" not in page.text   # меню скрыто
    qr = c.get("/account/totp/qr.svg")
    assert qr.status_code == 200 and qr.headers["content-type"].startswith("image/svg+xml")


def test_enrollment_rejects_wrong_code_and_secret_is_encrypted():
    ctx, c = _panel()
    _password(c)
    secret = _key(c)
    wrong = c.post("/account/totp/confirm", data={"code": "000000",
                                                  "csrf_token": _csrf(c, "/account/totp")},
                   headers=ORIGIN)
    assert wrong.status_code == 401
    raw = ctx.db.one("SELECT totp_pending FROM admins WHERE username = 'root'")[0]
    assert secret not in bytes(raw)
    assert totp.secret_base32(secret).encode() not in bytes(raw)


def test_full_login_flow_with_code_and_replay_protection():
    ctx, c = _panel()
    secret = _enroll(c)
    assert c.get("/users").status_code == 200
    assert ctx.audit.count({"kind": "admin_totp_enrolled"}) == 1
    c.cookies.clear()
    # второй вход: пароль -> этап кода
    assert _password(c).headers["location"] == "/login/totp"
    assert c.get("/users", follow_redirects=False).headers["location"] == "/login/totp"
    token = _csrf(c, "/login/totp")
    bad = c.post("/login/totp", data={"code": "123456", "csrf_token": token}, headers=ORIGIN)
    assert bad.status_code == 401
    # код, уже использованный при подключении, повторно не принимается
    row = ctx.repos.admins.get("root")
    used = totp.hotp(secret, row["totp_last_step"])
    assert c.post("/login/totp", data={"code": used, "csrf_token": token},
                  headers=ORIGIN).status_code == 401
    good = totp.hotp(secret, row["totp_last_step"] + 1)
    resp = c.post("/login/totp", data={"code": good, "csrf_token": token},
                  headers=ORIGIN, follow_redirects=False)
    assert resp.status_code == 303 and c.get("/users").status_code == 200
    kinds = [r["details"].get("mfa") for r in ctx.audit.query({"kind": "admin_login"})]
    assert "totp" in kinds
    assert ctx.audit.count({"kind": "admin_totp_failed"}) >= 2


def test_session_token_rotates_after_second_factor():
    ctx, c = _panel()
    _password(c)
    stage_token = c.cookies.get("keyauth_session")
    _key(c)
    secret = _key(c)                        # ключ стабилен при перезагрузке страницы
    c.post("/account/totp/confirm", data={"code": totp.totp(secret, time.time()),
                                          "csrf_token": _csrf(c, "/account/totp")},
           headers=ORIGIN)
    assert c.cookies.get("keyauth_session") != stage_token
    assert ctx.db.one("SELECT COUNT(*) FROM admin_sessions")[0] == 1


def test_code_failures_are_throttled():
    ctx, c = _panel()
    _enroll(c)
    c.cookies.clear()
    _password(c)
    token = _csrf(c, "/login/totp")
    for _ in range(3):
        c.post("/login/totp", data={"code": "000000", "csrf_token": token}, headers=ORIGIN)
    resp = c.post("/login/totp", data={"code": "111111", "csrf_token": token}, headers=ORIGIN)
    assert resp.status_code == 429


def test_stage_session_expires():
    ctx, c = _panel()
    _password(c)
    ctx.db.execute("UPDATE admin_sessions SET created_at = ?", (time.time() - 3600,))
    resp = c.get("/account/totp", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"


def test_reset_by_other_admin_only():
    ctx, c = _panel()
    _enroll(c, "root")
    other = TestClient(c.app)
    _enroll(other, "second")
    token = _csrf(c, "/admins")
    own = c.post("/admins/root/totp/reset", data={"csrf_token": token}, headers=ORIGIN)
    assert own.status_code == 409
    resp = c.post("/admins/second/totp/reset", data={"csrf_token": token}, headers=ORIGIN)
    assert resp.status_code == 200
    assert ctx.repos.admins.get("second")["totp_secret"] is None
    assert other.get("/", follow_redirects=False).status_code == 303   # сеансы завершены
    assert ctx.audit.count({"kind": "admin_totp_reset"}) == 1


def test_enrolled_admin_cannot_reenroll_himself():
    ctx, c = _panel()
    _enroll(c)
    page = c.get("/account/totp")
    assert "подключена" in page.text
    resp = c.post("/account/totp/confirm", data={"code": "123456",
                                                 "csrf_token": _csrf(c, "/admins")},
                  headers=ORIGIN)
    assert resp.status_code == 409


def test_totp_optional_when_not_required():
    ctx = make_ctx(totp_required=False)
    app = create_panel_app(ctx)
    ctx.repos.admins.add("root", app.state.hasher.hash(PASSWORD), "admin")
    c = TestClient(app)
    assert _password(c).headers["location"] == "/"
