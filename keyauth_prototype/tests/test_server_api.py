"""API станций: ресурсы /api/v1, проверка входных данных, журнал аудита.

Идентичность станции подменяется зависимостью (заголовок X-Test-Station);
сам механизм mTLS проверяется в test_server_mtls.py.
"""
import base64
import json

import pytest
from fastapi.testclient import TestClient

from server_helpers import (
    SID_A, SID_B, login_samples, make_ctx, provision, rng, station_client, window_samples,
)
from synthetic import login_user, typing_user

from keyauth.server.api import create_station_app

H = {"X-Test-Station": "ws1"}


def _client():
    ctx = make_ctx()
    provision(ctx)
    return ctx, station_client(ctx)


def test_without_certificate_access_is_denied():
    ctx = make_ctx()
    client = TestClient(create_station_app(ctx))  # без подмены: в scope нет сертификата
    assert client.get("/api/v1/policy").status_code == 403


def test_openapi_and_docs_disabled():
    _, c = _client()
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path, headers=H).status_code == 404


def test_policy_and_conditional_get():
    _, c = _client()
    r = c.get("/api/v1/policy", headers=H)
    assert r.status_code == 200 and r.json()["version"] == 1
    assert c.get("/api/v1/policy?have=1", headers=H).status_code == 304
    assert c.get("/api/v1/policy?have=-1", headers=H).status_code == 422


def test_enrollment_and_template_download():
    _, c = _client()
    path = f"/api/v1/users/{SID_A}/templates/login"
    assert c.get(path, headers=H).status_code == 404
    r = rng(20)
    resp = c.post(f"/api/v1/users/{SID_A}/enrollment/login",
                  json={"vectors": login_samples(r, login_user(r))}, headers=H)
    assert resp.status_code == 201
    art = json.loads(base64.b64decode(resp.json()["artifact"]))
    assert art["kind"] == "template" and art["payload"]["user_id"] == SID_A
    assert c.get(path, headers=H).json()["version"] == 1
    assert c.get(path + "?have=1", headers=H).status_code == 304
    # шаблон пользователя другой станции недоступен
    assert c.get(path, headers={"X-Test-Station": "ws2"}).status_code == 403


@pytest.mark.parametrize("body", [
    {"vectors": [[0.1, 0.2]], "extra": 1},                 # лишнее поле
    {"vectors": "abc"},
    {"vectors": [[0.1] * 500]},                            # слишком длинный вектор
    {"vectors": [[float("nan")]]},
])
def test_invalid_bodies_rejected_without_echo(body):
    _, c = _client()
    raw = json.dumps(body, allow_nan=True)
    resp = c.post(f"/api/v1/users/{SID_A}/enrollment/login", content=raw,
                  headers={**H, "Content-Type": "application/json"})
    assert resp.status_code == 422
    assert resp.json() == {"detail": "некорректные данные запроса"}


def test_invalid_sid_and_mode_in_path():
    _, c = _client()
    assert c.get("/api/v1/users/alice/templates/login", headers=H).status_code == 422
    assert c.get(f"/api/v1/users/{SID_A}/templates/admin", headers=H).status_code == 422


def test_body_size_limit():
    ctx, c = _client()
    big = "x" * (ctx.config.api.max_body_bytes + 10)
    resp = c.post("/api/v1/audit", content=big,
                  headers={**H, "Content-Type": "application/json"})
    assert resp.status_code == 413


def test_continuous_enrollment_via_api():
    _, c = _client()
    r = rng(21)
    c.post(f"/api/v1/users/{SID_A}/enrollment/login",
           json={"vectors": login_samples(r, login_user(r))}, headers=H)
    resp = c.post(f"/api/v1/users/{SID_A}/enrollment/continuous",
                  json={"windows": window_samples(r, typing_user(r))}, headers=H)
    assert resp.status_code == 201


def test_reenrollment_endpoints():
    ctx, c = _client()
    resp = c.post(f"/api/v1/users/{SID_A}/reenrollment-requests", json={"mode": "login"},
                  headers=H)
    assert resp.status_code == 201
    req_id = resp.json()["id"]
    assert c.get(f"/api/v1/users/{SID_A}/reenrollment-requests/{req_id}",
                 headers=H).json()["status"] == "pending"
    assert c.post(f"/api/v1/users/{SID_A}/reenrollment-requests", json={"mode": "x"},
                  headers=H).status_code == 422


def _event(seq, kind="login_success", **fields):
    return {"seq": seq, "kind": kind, "at": 1_700_000_000.0 + seq, "fields": fields}


def test_audit_upload_idempotent_with_gap_detection():
    ctx, c = _client()
    resp = c.post("/api/v1/audit", json={"events": [_event(1, sid=SID_A, score=0.7),
                                                    _event(2, "station_locked")]}, headers=H)
    assert resp.json() == {"acked_up_to": 2}
    # повтор того же пакета не дублирует записи
    c.post("/api/v1/audit", json={"events": [_event(1, sid=SID_A), _event(2)]}, headers=H)
    assert ctx.audit.count({"source": "station"}) == 2
    # пропуск номеров фиксируется событием сервера
    assert c.post("/api/v1/audit", json={"events": [_event(5)]}, headers=H).json() == \
        {"acked_up_to": 5}
    assert ctx.audit.count({"kind": "audit_gap"}) == 1
    rows = ctx.audit.query({"source": "station", "kind": "login_success"})
    assert rows[-1]["sid"] == SID_A and rows[-1]["station_seq"] == 1   # новые первыми
    assert ctx.audit.verify_chain().ok


@pytest.mark.parametrize("event", [
    _event(1, "unknown_kind"),
    _event(1, password="secret"),
    _event(1, keys="abc"),
    _event(1, nested={"a": 1}),
    {"seq": 0, "kind": "login_success", "at": 1.0, "fields": {}},
])
def test_audit_rejects_bad_events(event):
    ctx, c = _client()
    assert c.post("/api/v1/audit", json={"events": [event]}, headers=H).status_code == 422
    assert ctx.audit.count({"source": "station"}) == 0


def test_adaptation_endpoint():
    ctx, c = _client()
    r = rng(22)
    profile = login_user(r)
    c.post(f"/api/v1/users/{SID_A}/enrollment/login",
           json={"vectors": login_samples(r, profile)}, headers=H)
    resp = c.post(f"/api/v1/users/{SID_A}/adaptation/login",
                  json={"template_version": 1, "items": login_samples(r, profile, 20)},
                  headers=H)
    assert resp.status_code == 200 and resp.json()["accepted"] > 0
    stale = c.post(f"/api/v1/users/{SID_A}/adaptation/login",
                   json={"template_version": 1, "items": login_samples(r, profile, 5)},
                   headers=H)
    assert stale.status_code in (200, 409)
    other = c.post(f"/api/v1/users/{SID_B}/adaptation/login",
                   json={"template_version": 1, "items": login_samples(r, profile, 5)},
                   headers=H)
    assert other.status_code == 403
