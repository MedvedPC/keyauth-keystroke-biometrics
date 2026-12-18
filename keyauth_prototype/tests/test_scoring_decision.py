"""Пороговое правило, накопление уверенности, детектор повтора."""
import dataclasses

import numpy as np
import pytest

from keyauth.model import Method, Policy
from keyauth.scoring import (
    BuildConfig, ConfidenceTracker, ContinuousScorer, LoginOutcome, TemplateScorer,
    WindowVerdict, build_continuous_template, build_login_template,
    score_from_normalized, verify_login,
)

from synthetic import login_user, login_vectors, typing_user, windows

pytest.importorskip("sklearn")
POLICY = Policy()


@pytest.fixture(scope="module")
def login_setup():
    rng = np.random.default_rng(20)
    owner = login_user(rng)
    t = build_login_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", login_vectors(rng, owner, 12), BuildConfig())
    return TemplateScorer(t), owner, rng


def test_score_scale():
    assert score_from_normalized(0.0) == 1.0
    assert score_from_normalized(1.0) == pytest.approx(0.5)   # граница калибровки
    np.testing.assert_allclose(score_from_normalized(np.array([2.0])), [0.25])


@pytest.mark.parametrize("method", list(Method))
def test_login_genuine_mostly_accepted_impostor_rejected(login_setup, method):
    scorer, owner, rng = login_setup
    policy = dataclasses.replace(POLICY, login_method=method.value)
    genuine = login_vectors(rng, owner, 100)
    impostor = login_vectors(rng, login_user(rng), 100)
    acc_g = np.mean([verify_login(scorer, policy, v).accepted for v in genuine])
    acc_i = np.mean([verify_login(scorer, policy, v).accepted for v in impostor])
    assert acc_g > 0.6
    assert acc_i < 0.05


def test_login_replay_of_template_mean_detected(login_setup):
    scorer, _, _ = login_setup
    res = verify_login(scorer, POLICY, np.array(scorer.template.feature_mean))
    assert res.outcome is LoginOutcome.REPLAY and not res.accepted


def test_login_replay_with_large_noise_not_flagged(login_setup):
    scorer, _, rng = login_setup
    mean = np.array(scorer.template.feature_mean)
    noisy = mean + rng.normal(0, 0.01, mean.size)
    assert verify_login(scorer, POLICY, noisy).outcome is not LoginOutcome.REPLAY


def test_login_length_mismatch_and_defect(login_setup):
    scorer, _, _ = login_setup
    assert verify_login(scorer, POLICY, np.full(25, 0.1)).outcome is LoginOutcome.TEMPLATE_MISMATCH
    assert verify_login(scorer, POLICY, None).outcome is LoginOutcome.DEFECTIVE_INPUT


def test_login_rejects_nan_vector(login_setup):
    scorer, _, _ = login_setup
    v = np.array(scorer.template.feature_mean)
    v[0] = np.nan
    with pytest.raises(ValueError):
        verify_login(scorer, POLICY, v)


def test_confidence_tracker_blocks_after_expected_windows():
    # Голос 0 каждое окно: C_k = 0.9^k; 0.9^11 ≈ 0.314, 0.9^12 ≈ 0.282 < 0.3.
    tr = ConfidenceTracker(POLICY)
    k = 0
    while not tr.below_block:
        tr.update(0.0)
        k += 1
    assert k == 12


def test_confidence_vote_is_binary():
    tr = ConfidenceTracker(POLICY)
    assert tr.vote(0.9) == 1.0
    assert tr.vote(0.5) == 1.0
    assert tr.vote(0.49) == 0.0
    tr.update(0.0)
    tr.reset()
    assert tr.confidence == 1.0


@pytest.fixture(scope="module")
def cont_setup():
    rng = np.random.default_rng(30)
    owner = typing_user(rng)
    t = build_continuous_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", windows(rng, owner, 50), BuildConfig(), POLICY)
    return t, owner, rng


def test_continuous_genuine_not_blocked_impostor_blocked(cont_setup):
    t, owner, rng = cont_setup
    genuine = ContinuousScorer(t, POLICY)
    assert not any(genuine.evaluate_window(w).block for w in windows(rng, owner, 60))

    impostor = ContinuousScorer(t, POLICY)
    results = [impostor.evaluate_window(w) for w in windows(rng, typing_user(rng), 60)]
    blocked_at = next(i for i, r in enumerate(results) if r.block)
    assert blocked_at < 30


def test_continuous_injected_events_block_immediately(cont_setup):
    t, owner, rng = cont_setup
    cs = ContinuousScorer(t, POLICY)
    res = cs.evaluate_window(windows(rng, owner, 1)[0], injected_count=3)
    assert res.verdict is WindowVerdict.REPLAY_INJECTED and res.block


def test_continuous_replay_of_template_mean_detected(cont_setup):
    t, _, _ = cont_setup
    cs = ContinuousScorer(t, POLICY)
    synthetic = {name: (m, 5) for name, m in zip(t.feature_order, t.feature_mean)}
    res = cs.evaluate_window(synthetic)
    assert res.verdict is WindowVerdict.REPLAY_DISTANCE and res.block


def test_continuous_low_coverage_window_does_not_vote(cont_setup):
    t, _, _ = cont_setup
    cs = ContinuousScorer(t, POLICY)
    res = cs.evaluate_window({"H.SPACE": (5.0, 1)})
    assert res.verdict is WindowVerdict.INSUFFICIENT
    assert res.confidence == 1.0 and not res.block


def test_continuous_requires_matching_mode(login_setup):
    scorer, _, _ = login_setup
    with pytest.raises(ValueError):
        ContinuousScorer(scorer.template, POLICY)
