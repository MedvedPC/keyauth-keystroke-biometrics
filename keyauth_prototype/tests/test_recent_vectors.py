"""Защита от повтора записанного ввода (RecentVectorsGuard)."""
import numpy as np
import pytest

from keyauth.scoring import RecentVectorsGuard

MAD = np.full(4, 0.02)


def test_empty_guard_never_flags():
    g = RecentVectorsGuard(MAD, count=0, min_distance=0.15)
    g.remember(np.zeros(4))                       # хранение выключено
    assert g.is_replay(np.zeros(4)) is False
    assert g.snapshot() == []


def test_exact_repeat_is_flagged_then_distinct_is_not():
    g = RecentVectorsGuard(MAD, count=8, min_distance=0.15)
    v = np.array([0.10, 0.12, 0.20, 0.08])
    assert g.is_replay(v) is False                # пусто
    g.remember(v)
    assert g.is_replay(v) is True                 # точный повтор
    assert g.is_replay(v + 0.002) is True         # 0.1 mad на признак -> 0.1 < 0.15
    assert g.is_replay(v + MAD * 2) is False      # 2 mad на признак -> далеко


def test_distance_is_mean_per_feature_in_mad_units():
    g = RecentVectorsGuard(MAD, count=4, min_distance=0.15)
    v = np.zeros(4)
    g.remember(v)
    probe = np.array([0.02, 0.0, 0.0, 0.0])       # 1 mad на одном признаке
    assert g.nearest_distance(probe) == pytest.approx(0.25)   # (1+0+0+0)/4


def test_capacity_evicts_oldest():
    g = RecentVectorsGuard(MAD, count=2, min_distance=0.15)
    a, b, c = np.zeros(4), np.ones(4) * 0.5, np.ones(4) * 0.9
    for v in (a, b, c):
        g.remember(v)
    assert g.is_replay(a) is False                # a вытеснен
    assert g.is_replay(c) is True
    assert len(g.snapshot()) == 2


def test_rejects_incompatible_vector():
    g = RecentVectorsGuard(MAD, count=2, min_distance=0.15)
    with pytest.raises(ValueError):
        g.remember(np.zeros(3))
