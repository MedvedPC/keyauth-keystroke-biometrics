"""Тесты метрик на заранее известных случаях."""
import numpy as np

from keyexp import metrics


def test_eer_perfect_separation():
    gen = np.full(100, 0.9)
    imp = np.full(100, 0.1)
    roc = metrics.roc_eer(gen, imp)
    assert roc.eer == 0.0
    assert roc.auc > 0.99


def test_eer_complete_overlap():
    rng = np.random.default_rng(0)
    x = rng.normal(0.5, 0.1, 5000)
    y = rng.normal(0.5, 0.1, 5000)
    roc = metrics.roc_eer(x, y)
    assert abs(roc.eer - 0.5) < 0.05


def test_eer_known_gaussian():
    # Два нормальных с разнесением 2σ: аналитический EER = Φ(−1) ≈ 0.1587.
    rng = np.random.default_rng(1)
    gen = rng.normal(1.0, 1.0, 200_000)
    imp = rng.normal(-1.0, 1.0, 200_000)
    roc = metrics.roc_eer(gen, imp)
    assert abs(roc.eer - 0.1587) < 0.01


def test_far_frr_monotone():
    gen = np.linspace(0.4, 1.0, 100)
    imp = np.linspace(0.0, 0.6, 100)
    far_lo, frr_lo = metrics.far_frr_at(gen, imp, 0.2)
    far_hi, frr_hi = metrics.far_frr_at(gen, imp, 0.8)
    assert far_hi <= far_lo       # выше порог — меньше ложный доступ
    assert frr_hi >= frr_lo       # выше порог — больше ложный отказ


def test_clopper_pearson_bounds():
    lo, hi = metrics.clopper_pearson(0, 100)
    assert lo == 0.0 and 0.0 < hi < 0.05
    lo, hi = metrics.clopper_pearson(50, 100)
    assert lo < 0.5 < hi


def test_bootstrap_ci_contains_point():
    rng = np.random.default_rng(2)
    per = {f"p{i}": (rng.normal(1, 1, 50), rng.normal(-1, 1, 50)) for i in range(30)}
    res = metrics.bootstrap_eer(per, 200, rng)
    assert res["ci_low"] <= res["eer"] <= res["ci_high"]


def test_rule_of_three():
    assert abs(metrics.rule_of_three_upper(1000) - 0.003) < 1e-9
