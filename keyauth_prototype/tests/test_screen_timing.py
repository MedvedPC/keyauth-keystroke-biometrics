"""Тайминги экрана проверки: пары нажатие–отпускание и исправления."""
from keyauth.platform_.windows.screen_app import KeyTimingTracker


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        self.t += 0.05
        return self.t


def test_pairs_in_order():
    c = Clock()
    tr = KeyTimingTracker(c)
    for ch in "abc":
        tr.on_down(ch, ch)
        tr.on_up(ch)
    times = tr.key_times()
    assert len(times) == 3
    assert all(up > down for down, up in times)
    assert times[0][0] < times[1][0] < times[2][0]


def test_autorepeat_does_not_add_position():
    c = Clock()
    tr = KeyTimingTracker(c)
    tr.on_down("a", "a")
    tr.on_down("a", "a", repeat=True)
    tr.on_down("a", "a", repeat=True)
    tr.on_up("a")
    assert tr.count == 1
    assert len(tr.key_times()) == 1
    assert not tr.incomplete


def test_backspace_removes_last_position():
    c = Clock()
    tr = KeyTimingTracker(c)
    for ch in "ab":
        tr.on_down(ch, ch)
        tr.on_up(ch)
    tr.on_down("BackSpace", "")
    times = tr.key_times()
    assert len(times) == 1
    assert tr.count == 1


def test_modifier_and_enter_are_ignored():
    c = Clock()
    tr = KeyTimingTracker(c)
    tr.on_down("Shift_L", "")
    tr.on_up("Shift_L")
    tr.on_down("a", "A")
    tr.on_up("a")
    tr.on_down("Return", "\r")
    tr.on_up("Return")
    assert tr.count == 1
    assert len(tr.key_times()) == 1


def test_incomplete_pair_is_defect():
    c = Clock()
    tr = KeyTimingTracker(c)
    tr.on_down("a", "a")
    assert tr.incomplete
    assert tr.key_times() == []
