"""Эквивалентность обобщённого построения пути «коды» официальному построению.

modeling.build_continuous_any должен давать тот же шаблон, что официальный
keyauth.scoring.build_continuous_template, когда признаки названы по классам
клавиш. Это обосновывает, что путь «коды клавиш» (где имена признаков содержат
физические клавиши и официальная функция их отвергает) использует ту же
математику, а не её копию.
"""
import numpy as np

from keyauth.model.policy import Policy
from keyauth.scoring import build_continuous_template
from keyauth.scoring.build import BuildConfig

from keyexp import modeling


def test_build_equivalent_on_class_windows(proto_synthetic):
    rng = np.random.default_rng(7)
    profile = proto_synthetic.typing_user(rng)
    windows = proto_synthetic.windows(rng, profile, count=60, size=40, step=10)
    cfg = BuildConfig(methods=("manhattan_scaled", "euclidean"))
    policy = Policy()

    official = build_continuous_template("S-1-5-21-1-2-3-1001", "ws", windows, cfg, policy)
    mine = modeling.build_continuous_any("S-1-5-21-1-2-3-1001", "ws", windows, cfg, policy)

    assert official.feature_order == mine.feature_order
    assert np.allclose(official.feature_mean, mine.feature_mean)
    assert np.allclose(official.feature_mad, mine.feature_mad)
    assert np.allclose(official.feature_std, mine.feature_std)
    for m in ("manhattan_scaled", "euclidean"):
        assert np.isclose(official.calibration[m]["d_ref"], mine.calibration[m]["d_ref"])


def test_codes_path_builds_and_scores(proto_synthetic):
    # Путь «коды»: имена признаков с физическими клавишами; официальная функция
    # их отвергла бы, обобщённая — строит шаблон, и его можно оценивать.
    from keyauth.events import KeyEvent
    from keyauth.config import FeatureConfig
    from keyauth.features import continuous
    from keyexp.data.keymap import CodeKey

    rng = np.random.default_rng(8)
    # Поток событий с физическими клавишами (коды).
    keys = ["KeyA", "KeyS", "Space", "KeyD", "KeyF"]
    events = []
    t = 0.0
    for _ in range(600):
        code = keys[rng.integers(len(keys))]
        kc = CodeKey(code)
        events.append(KeyEvent(kc, True, t))
        events.append(KeyEvent(kc, False, t + 0.08))
        t += 0.15
    cfg = FeatureConfig()
    windows = modeling.window_feature_dicts(events, 40, 10, cfg)[:50]
    assert any(name.startswith("H.Key") for w in windows for name in w)
    tmpl = modeling.build_continuous_any("S-1-5-21-1-2-3-1001", "ws", windows,
                                         BuildConfig(methods=("manhattan_scaled",)), Policy())
    sc = modeling.scorer(tmpl)
    X = modeling.window_matrix(windows[:5], tmpl)
    from keyauth.model.method import Method
    s = sc.scores(X, Method.MANHATTAN_SCALED)
    assert np.all((s > 0) & (s <= 1))
