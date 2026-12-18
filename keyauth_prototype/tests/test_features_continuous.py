"""Тесты признаков непрерывного режима (агрегаты по окну свободного набора)."""
import numpy as np
import pytest

from keyauth.config import FeatureConfig
from keyauth.events import KeyEvent
from keyauth.features import continuous
from keyauth.keyclasses import KeyClass

CFG = FeatureConfig()

# Окно из четырёх нажатий: LEFT_HOME, RIGHT_HOME, LEFT_HOME, SPACE.
#   p0 LEFT_HOME  down=0.00 up=0.09  H=0.09
#   p1 RIGHT_HOME down=0.20 up=0.33  H=0.13
#   p2 LEFT_HOME  down=0.50 up=0.60  H=0.10
#   p3 SPACE      down=0.70 up=0.80  H=0.10
_PRESSES = [
    (KeyClass.LEFT_HOME, 0.00, 0.09),
    (KeyClass.RIGHT_HOME, 0.20, 0.33),
    (KeyClass.LEFT_HOME, 0.50, 0.60),
    (KeyClass.SPACE, 0.70, 0.80),
]


def _events():
    evs = []
    for kc, t_down, t_up in _PRESSES:
        evs.append(KeyEvent(kc, True, t_down))
        evs.append(KeyEvent(kc, False, t_up))
    return evs


def test_extract_window_hold_means_by_class():
    feats = continuous.extract_window(_events(), CFG)
    # Среднее удержание LEFT_HOME по двум наблюдениям: (0.09 + 0.10) / 2.
    mean, count = feats["H.LEFT_HOME"]
    assert count == 2
    assert mean == pytest.approx(0.095, abs=1e-9)
    assert feats["H.RIGHT_HOME"][1] == 1
    assert feats["H.SPACE"][1] == 1


def test_extract_window_pair_intervals():
    feats = continuous.extract_window(_events(), CFG)
    # DD — интервал между нажатиями соседних клавиш.
    assert feats["DD.LEFT_HOME.RIGHT_HOME"][0] == pytest.approx(0.20, abs=1e-9)
    assert feats["DD.RIGHT_HOME.LEFT_HOME"][0] == pytest.approx(0.30, abs=1e-9)
    # UD — интервал от отпускания предыдущей до нажатия следующей.
    assert feats["UD.RIGHT_HOME.LEFT_HOME"][0] == pytest.approx(0.17, abs=1e-9)
    assert feats["UD.LEFT_HOME.RIGHT_HOME"][0] == pytest.approx(0.11, abs=1e-9)


def test_vectorize_projects_and_imputes():
    feats = continuous.extract_window(_events(), CFG)
    order = ["H.LEFT_HOME", "DD.LEFT_HOME.RIGHT_HOME", "H.MISSING"]
    impute = {"H.MISSING": 0.5}
    vec = continuous.vectorize(feats, order, impute)
    np.testing.assert_allclose(vec, [0.095, 0.20, 0.5], atol=1e-9)


def test_vectorize_missing_without_impute_is_nan():
    feats = continuous.extract_window(_events(), CFG)
    vec = continuous.vectorize(feats, ["H.NOPE"], impute={})
    assert np.isnan(vec[0])


def test_iter_windows_sliding():
    # 10 нажатий, окно 4, шаг 2 -> старты 0,2,4,6 (4 окна).
    evs = []
    for i in range(10):
        evs.append(KeyEvent(KeyClass.LEFT_HOME, True, float(i)))
        evs.append(KeyEvent(KeyClass.LEFT_HOME, False, float(i) + 0.05))
    windows = list(continuous.iter_windows(evs, size=4, step=2))
    assert len(windows) == 4


def test_pause_longer_than_max_interval_excluded():
    # Два нажатия с паузой 5 с: интервал — пауза, а не ритм; удержания остаются.
    evs = [
        KeyEvent(KeyClass.LEFT_HOME, True, 0.0), KeyEvent(KeyClass.LEFT_HOME, False, 0.1),
        KeyEvent(KeyClass.RIGHT_HOME, True, 5.0), KeyEvent(KeyClass.RIGHT_HOME, False, 5.1),
    ]
    feats = continuous.extract_window(evs, CFG)
    assert "DD.LEFT_HOME.RIGHT_HOME" not in feats
    assert "UD.LEFT_HOME.RIGHT_HOME" not in feats
    assert "H.RIGHT_HOME" in feats
