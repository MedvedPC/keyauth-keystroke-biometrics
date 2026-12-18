"""Сервер: политика, регистрация, повторная регистрация, версии, права станции."""
import time

import pytest

from server_helpers import (
    SID_A, SID_B, login_samples, make_ctx, provision, rng, window_samples,
)
from synthetic import login_user, typing_user

from keyauth.crypto.artifacts import open_policy, open_template
from keyauth.crypto.ed25519 import Ed25519Verifier
from keyauth.server.errors import BadRequest, Conflict, Forbidden, NotFound

V = Ed25519Verifier()


def _enrolled(seed=1):
    ctx = make_ctx()
    provision(ctx)
    r = rng(seed)
    profile = login_user(r)
    version, blob = ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, profile))
    return ctx, r, profile, version, blob


def test_initial_policy_is_signed_and_verifiable_by_station():
    ctx = make_ctx()
    policy, blob = ctx.issuing.current_policy()
    assert policy.version == 1
    assert open_policy(blob, V, ctx.keys.public_key(), accepted_version=None) == policy


def test_issue_policy_increments_version_and_validates():
    ctx = make_ctx()
    new = ctx.issuing.issue_policy({"login_threshold": 0.55, "version": 99}, "root")
    assert new.version == 2 and new.login_threshold == 0.55   # версию задаёт сервер
    with pytest.raises(BadRequest):
        ctx.issuing.issue_policy({"adaptation_min_score": 0.1}, "root")   # ниже порогов
    with pytest.raises(BadRequest):
        ctx.issuing.issue_policy({"debug_accept_all": True}, "root")
    assert ctx.issuing.current_policy()[0].version == 2


def test_first_enrollment_issues_version_1_and_consumes_permission():
    ctx, r, profile, version, blob = _enrolled()
    assert version == 1
    t = open_template(blob, V, ctx.keys.public_key(), user_id=SID_A, station_id="ws1",
                      mode="login", accepted_version=None)
    assert t.version == 1
    assert not ctx.repos.users.binding(SID_A, "ws1")["enroll_allowed"]
    with pytest.raises(Forbidden):               # повторно — только по запросу
        ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, profile))
    anchors = ctx.issuing.pool_items(SID_A, "ws1", "login", "anchor")
    assert len(anchors) == 12


def test_reenrollment_requires_admin_approval_and_issues_next_version():
    ctx, r, profile, *_ = _enrolled()
    req_id, status = ctx.issuing.request_reenrollment("ws1", SID_A, "login")
    assert status == "pending"
    assert ctx.issuing.request_reenrollment("ws1", SID_A, "login")[0] == req_id  # идемпотентно
    with pytest.raises(Forbidden):
        ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, profile))
    ctx.issuing.decide_reenrollment(req_id, True, "root")
    assert ctx.issuing.reenrollment_status("ws1", SID_A, req_id) == "approved"
    new_profile = login_user(r, length=12)       # новый пароль другой длины
    version, _ = ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, new_profile))
    assert version == 2                          # не 1: иначе станция отвергнет откат
    assert ctx.issuing.reenrollment_status("ws1", SID_A, req_id) == "used"
    with pytest.raises(Forbidden):               # запрос использован
        ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, new_profile))


def test_approved_request_expires():
    ctx, r, profile, *_ = _enrolled()
    req_id, _ = ctx.issuing.request_reenrollment("ws1", SID_A, "login")
    ctx.issuing.decide_reenrollment(req_id, True, "root")
    ctx.db.execute("UPDATE reenroll_requests SET expires_at = ? WHERE id = ?",
                   (time.time() - 1, req_id))
    with pytest.raises(Forbidden):
        ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, profile))
    assert ctx.issuing.reenrollment_status("ws1", SID_A, req_id) == "expired"


def test_declined_request_cannot_be_redecided():
    ctx, *_ = _enrolled()
    req_id, _ = ctx.issuing.request_reenrollment("ws1", SID_A, "login")
    ctx.issuing.decide_reenrollment(req_id, False, "root")
    with pytest.raises(Conflict):
        ctx.issuing.decide_reenrollment(req_id, True, "root")


def test_request_status_hidden_from_other_station():
    ctx, *_ = _enrolled()
    provision(ctx, station="ws2", sid=SID_A, fingerprint="cd" * 32)
    req_id, _ = ctx.issuing.request_reenrollment("ws1", SID_A, "login")
    with pytest.raises(NotFound):
        ctx.issuing.reenrollment_status("ws2", SID_A, req_id)


def test_continuous_enrollment_requires_login_template():
    ctx = make_ctx()
    provision(ctx)
    r = rng(2)
    with pytest.raises(Conflict):
        ctx.issuing.enroll_continuous("ws1", SID_A, window_samples(r, typing_user(r)))
    ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, login_user(r)))
    version, _ = ctx.issuing.enroll_continuous("ws1", SID_A, window_samples(r, typing_user(r)))
    assert version == 1


def test_enrollment_input_validation():
    ctx = make_ctx()
    provision(ctx)
    r = rng(3)
    good = login_samples(r, login_user(r))
    with pytest.raises(BadRequest):
        ctx.issuing.enroll_login("ws1", SID_A, good[:5])            # меньше n_reference_samples
    bad = [row[:] for row in good]
    bad[0][0] = 1e6
    with pytest.raises(BadRequest):
        ctx.issuing.enroll_login("ws1", SID_A, bad)                 # вне диапазона
    windows = window_samples(r, typing_user(r))
    windows[0]["H.LEFT_TOP'; DROP"] = [0.1, 1]
    ctx.issuing.enroll_login("ws1", SID_A, good)
    with pytest.raises(BadRequest):
        ctx.issuing.enroll_continuous("ws1", SID_A, windows)       # имя признака вне формата


@pytest.mark.parametrize("setup", ["unbound", "station_disabled", "user_disabled", "unknown"])
def test_station_rights(setup):
    ctx = make_ctx()
    provision(ctx)
    provision(ctx, station="ws2", sid=SID_B, fingerprint="cd" * 32)
    station, sid = "ws1", SID_A
    if setup == "unbound":
        sid = SID_B                              # SID_B закреплён только за ws2
    elif setup == "station_disabled":
        ctx.repos.stations.set_enabled("ws1", False)
    elif setup == "user_disabled":
        ctx.repos.users.set_enabled(SID_A, False)
    else:
        station = "ws9"
    r = rng(4)
    with pytest.raises(Forbidden):
        ctx.issuing.enroll_login(station, sid, login_samples(r, login_user(r)))


def test_reissue_creates_new_version_with_old_content():
    ctx, r, profile, *_ = _enrolled()
    req_id, _ = ctx.issuing.request_reenrollment("ws1", SID_A, "login")
    ctx.issuing.decide_reenrollment(req_id, True, "root")
    ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, login_user(r)))
    v3 = ctx.issuing.reissue_template(SID_A, "ws1", "login", 1, "root")
    assert v3 == 3
    _, t1 = ctx.issuing.template_version(SID_A, "ws1", "login", 1)
    _, t3 = ctx.issuing.template_version(SID_A, "ws1", "login", 3)
    assert t3.feature_mean == t1.feature_mean and t3.version == 3
    rows = ctx.repos.templates.versions(SID_A, "ws1", "login")
    assert [(x["version"], x["source"], x["parent_version"]) for x in rows] == \
        [(3, "reissue", 1), (2, "enrollment", 1), (1, "enrollment", None)]


def test_user_delete_removes_biometric_data():
    ctx, *_ = _enrolled()
    ctx.repos.users.delete(SID_A)
    for table in ("templates", "vector_pool", "user_stations"):
        assert ctx.db.one(f"SELECT COUNT(*) AS n FROM {table}")["n"] == 0  # nosec B608 — имя таблицы из литерала теста
