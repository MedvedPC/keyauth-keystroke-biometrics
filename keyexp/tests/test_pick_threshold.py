"""Выбор порога по ROC с ограничением FAR (keyexp.pick_threshold)."""
import numpy as np
import pytest

from keyexp.pick_threshold import pick_threshold


def test_separated_scores_small_threshold():
    rng = np.random.default_rng(4)
    genuine = rng.normal(0.85, 0.05, 500)
    impostor = rng.normal(0.25, 0.05, 500)
    res = pick_threshold(genuine, impostor, max_far=0.05)
    assert res["far"] <= 0.05
    assert res["frr"] < 0.01
    # порог — наименьший с FAR ≤ 5 %, поэтому выше 90-го процентиля «чужих»
    assert res["threshold"] > float(np.quantile(impostor, 0.9))
    assert res["threshold"] <= float(genuine.min())
    assert res["eer"] < 0.01


def test_overlapping_scores_respects_far():
    rng = np.random.default_rng(5)
    genuine = rng.normal(0.55, 0.15, 400)
    impostor = rng.normal(0.45, 0.15, 400)
    res = pick_threshold(genuine, impostor, max_far=0.1)
    assert res["far"] <= 0.1
    assert 0.0 < res["frr"] < 1.0
    assert res["n_genuine"] == 400 and res["n_impostor"] == 400


def test_rejects_empty_and_bad_far():
    with pytest.raises(ValueError):
        pick_threshold([], [0.1, 0.2])
    with pytest.raises(ValueError):
        pick_threshold([0.9], [], )
    with pytest.raises(ValueError):
        pick_threshold([0.9], [0.1], max_far=0.0)
