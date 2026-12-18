"""Построение шаблона и калибровка."""
import numpy as np
import pytest

from keyauth.features import fixed_text
from keyauth.model import Method, Policy
from keyauth.scoring import BuildConfig, build_continuous_template, build_login_template
from keyauth.scoring.build import loo_distances

from synthetic import login_user, login_vectors, typing_user, windows

pytest.importorskip("sklearn")
CFG = BuildConfig()


def test_login_template_structure():
    rng = np.random.default_rng(10)
    x = login_vectors(rng, login_user(rng), 12)
    t = build_login_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", x, CFG)
    assert t.mode == "login" and t.version == 1
    assert t.feature_order == fixed_text.feature_names(10)
    assert len(t.feature_mean) == 28
    assert t.available_methods() == set(Method)
    for entry in t.calibration.values():
        assert entry["d_ref"] > 0 and entry["n"] == 12
        assert entry["d_min"] <= entry["d_ref"]
    assert t.build_params["calibration_quantile"] == CFG.calibration_quantile


def test_calibration_is_loo_quantile():
    rng = np.random.default_rng(11)
    x = login_vectors(rng, login_user(rng), 12)
    t = build_login_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", x, CFG)
    d = loo_distances(x, CFG, Method.MANHATTAN_SCALED)
    assert t.calibration["manhattan_scaled"]["d_ref"] == pytest.approx(np.quantile(d, 0.95))


def test_subset_of_methods_without_sklearn_parts():
    rng = np.random.default_rng(12)
    x = login_vectors(rng, login_user(rng), 8)
    cfg = BuildConfig(methods=("manhattan_scaled", "euclidean"))
    t = build_login_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", x, cfg)
    assert t.precision is None and t.ocsvm is None
    assert t.available_methods() == {Method.MANHATTAN_SCALED, Method.EUCLIDEAN}


@pytest.mark.parametrize("bad", [
    np.full((3, 28), 0.1),                     # мало векторов
    np.full((8, 27), 0.1),                     # длина не 3L-2
    np.vstack([np.full((7, 28), 0.1), np.full((1, 28), np.nan)]),
    np.full((8, 28), 50.0),                    # вне допустимого диапазона
])
def test_login_build_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        build_login_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", bad, CFG)


def test_identical_enrolment_vectors_rejected():
    # Одинаковые эталонные вводы — признак программного ввода при регистрации.
    x = np.tile(np.linspace(0.05, 0.3, 28), (8, 1))
    with pytest.raises(ValueError):
        build_login_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", x, CFG)


def test_continuous_template_feature_selection_and_imputation():
    rng = np.random.default_rng(13)
    ws = windows(rng, typing_user(rng), 30)
    t = build_continuous_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", ws, CFG, Policy())
    assert t.mode == "continuous"
    # Каждый признак шаблона встречается не менее чем в половине окон.
    for name in t.feature_order:
        assert sum(name in w for w in ws) >= 0.5 * len(ws)
    assert all(np.isfinite(t.feature_mean))
    assert t.available_methods() == set(Method)
    # Окно 40, шаг 10: с каждой стороны 3 перекрывающихся соседа.
    assert t.calibration["manhattan_scaled"]["exclusion_radius"] == 3


def test_loo_exclusion_removes_neighbours():
    # Векторы-«цепочка»: соседи близки. Исключение соседей увеличивает
    # расстояние скользящего контроля.
    x = np.cumsum(np.full((20, 3), 0.01), axis=0) + np.random.default_rng(15).normal(0, 0.002, (20, 3))
    cfg = BuildConfig(methods=("euclidean",))
    plain = loo_distances(x, cfg, Method.EUCLIDEAN, 0)
    excl = loo_distances(x, cfg, Method.EUCLIDEAN, 3)
    assert np.all(excl[3:-3] >= plain[3:-3])


@pytest.mark.parametrize("bad_window", [
    {"H.LEFT_TOP; DROP TABLE": (0.1, 1)},       # недопустимое имя признака
    {"H.NOT_A_CLASS": (0.1, 1)},
    {"H.LEFT_TOP": (float("nan"), 1)},
    {"H.LEFT_TOP": (0.1, 0)},
    {"H.LEFT_TOP": 0.1},
])
def test_continuous_build_rejects_bad_window(bad_window):
    rng = np.random.default_rng(14)
    ws = windows(rng, typing_user(rng), 10)
    ws[3] = bad_window
    with pytest.raises(ValueError):
        build_continuous_template("S-1-5-21-1111111111-2222222222-3333333333-1001", "ws1", ws, CFG, Policy())
