"""Тесты признаков проверки при входе (позиционные признаки пароля)."""
import numpy as np

from keyauth.config import FeatureConfig
from keyauth.events import KeyEvent
from keyauth.features import fixed_text
from keyauth.keyclasses import classify_char

CFG = FeatureConfig()


def test_feature_names_layout():
    # Для длины L: L удержаний, затем L-1 интервалов DD, затем L-1 интервалов UD.
    assert fixed_text.feature_names(3) == [
        "H0", "H1", "H2",
        "DD0_1", "DD1_2",
        "UD0_1", "UD1_2",
    ]


def test_extract_repetition_clean():
    # Пароль из 3 позиций; подобранные тайминги дают известный вектор.
    #   поз.0: down=0.00 up=0.10  -> H=0.10
    #   поз.1: down=0.20 up=0.35  -> H=0.15
    #   поз.2: down=0.50 up=0.58  -> H=0.08
    key_times = [(0.00, 0.10), (0.20, 0.35), (0.50, 0.58)]
    vec = fixed_text.extract_repetition(key_times, CFG, expected_length=3)
    assert vec is not None
    expected = np.array([0.10, 0.15, 0.08,   # удержания H0..H2
                         0.20, 0.30,          # DD0_1, DD1_2
                         0.10, 0.15])         # UD0_1, UD1_2
    np.testing.assert_allclose(vec, expected, atol=1e-9)
    assert vec.shape == (3 * 3 - 2,)          # длина вектора 3L-2
    assert vec.dtype == float


def test_extract_repetition_wrong_length_returns_none():
    key_times = [(0.00, 0.10), (0.20, 0.35), (0.50, 0.58)]
    assert fixed_text.extract_repetition(key_times, CFG, expected_length=10) is None


def test_extract_repetition_lost_release_returns_none():
    # Удержание больше порога max_hold_s -> дефект -> None (повтор отбрасывается).
    key_times = [(0.0, CFG.max_hold_s + 0.5)]
    assert fixed_text.extract_repetition(key_times, CFG, expected_length=1) is None


def test_extract_repetition_autorepeat_returns_none():
    # Удержание <= autorepeat_hold_s -> вероятный автоповтор -> None.
    key_times = [(0.0, 0.0)]
    assert fixed_text.extract_repetition(key_times, CFG, expected_length=1) is None


def test_extract_from_events_matches_direct():
    # Тот же повтор, но из потока событий down/up (как из восстановленных данных).
    pos = [
        (classify_char("a"), 0.00, 0.10),
        (classify_char("b"), 0.20, 0.35),
        (classify_char("c"), 0.50, 0.58),
    ]
    events = []
    for kc, t_down, t_up in pos:
        events.append(KeyEvent(kc, True, t_down))
        events.append(KeyEvent(kc, False, t_up))
    vec = fixed_text.extract_from_events(events, CFG, expected_length=3)
    expected = np.array([0.10, 0.15, 0.08, 0.20, 0.30, 0.10, 0.15])
    assert vec is not None
    np.testing.assert_allclose(vec, expected, atol=1e-9)
