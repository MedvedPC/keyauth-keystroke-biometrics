"""Сервер: адаптация шаблона — отбор векторов, якорь, перестройка, дрейф."""
import math

import pytest

from server_helpers import SID_A, login_samples, make_ctx, provision, rng, window_samples
from synthetic import login_user, login_vectors, typing_user

from keyauth.server.adaptation import compute_drift
from keyauth.server.errors import BadRequest, Conflict, Forbidden


def _setup(seed=10, **adapt):
    ctx = make_ctx(**adapt)
    provision(ctx)
    r = rng(seed)
    profile = login_user(r)
    ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, profile))
    return ctx, r, profile


def test_genuine_batch_rebuilds_template_with_new_version():
    ctx, r, profile = _setup()
    res = ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 20))
    assert res["accepted"] >= 5 and res["new_version"] == 2
    rows = ctx.repos.templates.versions(SID_A, "ws1", "login")
    assert (rows[0]["source"], rows[0]["parent_version"]) == ("adaptation", 1)
    # якорь не изменился, использованные векторы помечены
    assert len(ctx.issuing.pool_items(SID_A, "ws1", "login", "anchor")) == 12
    assert ctx.repos.pool.count_unused(SID_A, "ws1", "login") == 0


def test_impostor_vectors_are_rejected_by_server_scoring():
    ctx, r, _ = _setup()
    impostor = login_user(r)
    res = ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, impostor, 20))
    assert res["accepted"] == 0 and res["new_version"] is None


def test_exact_template_center_and_duplicates_rejected():
    ctx, r, profile = _setup()
    _, tmpl = ctx.issuing.latest_template(SID_A, "ws1", "login")
    center = list(tmpl.feature_mean)             # «слишком точное» совпадение — повтор
    vec = login_samples(r, profile, 1)[0]
    res = ctx.adaptation.submit("ws1", SID_A, "login", 1, [center, vec, vec, vec])
    assert res["accepted"] <= 1


def test_stale_version_and_disabled_adaptation():
    ctx, r, profile = _setup()
    with pytest.raises(Conflict):
        ctx.adaptation.submit("ws1", SID_A, "login", 7, login_samples(r, profile, 5))
    ctx.repos.users.set_adaptation(SID_A, False)
    with pytest.raises(Forbidden):
        ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 5))


def test_batch_validation():
    ctx, r, profile = _setup()
    with pytest.raises(BadRequest):              # длина не совпадает с шаблоном
        ctx.adaptation.submit("ws1", SID_A, "login", 1, [[0.1] * 5])
    with pytest.raises(BadRequest):              # больше adaptation_batch_max
        ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 51))


def test_rebuild_waits_for_min_new_and_interval():
    ctx, r, profile = _setup(min_new=50, max_pool=100)
    res = ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 20))
    assert res["new_version"] is None
    ctx2, r2, p2 = _setup(min_interval_s=3600)
    res = ctx2.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r2, p2, 20))
    assert res["new_version"] is None


def test_share_of_new_vectors_is_limited():
    ctx, r, profile = _setup(max_new_share=0.25)
    ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 40))
    _, tmpl = ctx.issuing.latest_template(SID_A, "ws1", "login")
    n_anchor = 12
    k_max = math.floor(0.25 / 0.75 * n_anchor)
    assert tmpl.calibration["manhattan_scaled"]["n"] <= n_anchor + k_max


def test_adaptive_pool_is_bounded_anchor_kept():
    ctx, r, profile = _setup(min_new=10, max_pool=10)
    for _ in range(3):
        _, tmpl = ctx.issuing.latest_template(SID_A, "ws1", "login")
        ctx.adaptation.submit("ws1", SID_A, "login", tmpl.version, login_samples(r, profile, 30))
    assert len(ctx.repos.pool.rows(SID_A, "ws1", "login", "adaptive")) <= 10
    assert len(ctx.repos.pool.rows(SID_A, "ws1", "login", "anchor")) == 12


def test_large_drift_goes_to_admin_approval():
    ctx, r, profile = _setup(max_drift=1e-6)
    res = ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 20))
    assert res["pending_approval"] and res["new_version"] is None
    pending = ctx.repos.candidates.pending()
    assert len(pending) == 1
    # пока кандидат ждёт решения, новые перестройки не начинаются
    again = ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 20))
    assert not again["pending_approval"]
    version = ctx.adaptation.decide_candidate(pending[0]["id"], True, "root")
    assert version == 2
    assert ctx.repos.templates.versions(SID_A, "ws1", "login")[0]["created_by"] == "root"


def test_declined_candidate_and_stale_candidate():
    ctx, r, profile = _setup(max_drift=1e-6)
    ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 20))
    cand = ctx.repos.candidates.pending()[0]["id"]
    assert ctx.adaptation.decide_candidate(cand, False, "root") is None
    with pytest.raises(Conflict):
        ctx.adaptation.decide_candidate(cand, True, "root")
    # кандидат устаревает, если после него выпущена новая версия
    ctx.adaptation.submit("ws1", SID_A, "login", 1, login_samples(r, profile, 50))
    cand2 = ctx.repos.candidates.pending()[0]["id"]
    ctx.issuing.reissue_template(SID_A, "ws1", "login", 1, "root")
    with pytest.raises(Conflict):
        ctx.adaptation.decide_candidate(cand2, True, "root")


def test_drift_is_zero_for_anchor_only_template():
    from keyauth.scoring import build_login_template
    from synthetic import LIGHT_CFG
    r = rng(11)
    x = login_vectors(r, login_user(r), 12)
    t = build_login_template(SID_A, "ws1", x, LIGHT_CFG)
    assert compute_drift(t, x.tolist()) == pytest.approx(0.0, abs=1e-9)


def test_continuous_adaptation_uses_window_format():
    ctx = make_ctx()
    provision(ctx)
    r = rng(12)
    ctx.issuing.enroll_login("ws1", SID_A, login_samples(r, login_user(r)))
    typing = typing_user(r)
    ctx.issuing.enroll_continuous("ws1", SID_A, window_samples(r, typing, 50))
    res = ctx.adaptation.submit("ws1", SID_A, "continuous", 1, window_samples(r, typing, 50))
    assert res["accepted"] > 0
    assert res["rejected"] + res["accepted"] == 50
    impostor = ctx.adaptation.submit("ws1", SID_A, "continuous",
                                     res["new_version"] or 1,
                                     window_samples(r, typing_user(r), 30))
    assert impostor["accepted"] <= 3
