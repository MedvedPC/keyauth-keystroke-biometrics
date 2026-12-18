"""Платформонезависимые части платформенного слоя: самопроверка, запасной захват, выбор."""
import sys
from types import SimpleNamespace

import pytest

from keycollect.config import CollectConfig
from keycollect.events import CharEvent, RawKeyEvent
from keycollect.platform_.fakes import FakeClock
from keycollect.platform_.select import make_platform
from keycollect.platform_.tkcapture import TkKeySource, dev_keysym_to_vk
from keycollect.selftest import analyze_intervals

FREQ = 10_000_000


def test_intervals_quantized_vs_fine():
    step = int(0.015625 * FREQ)
    coarse = [i * step * (1 + i % 3) for i in range(40)]
    fine = [0]
    for i in range(40):
        fine.append(fine[-1] + int((0.083 + 0.0137 * (i % 7)) * FREQ))
    assert not analyze_intervals(coarse, FREQ).fine_resolution
    rep = analyze_intervals(sorted(fine), FREQ)
    assert rep.fine_resolution and rep.distinct_ms > 3
    assert analyze_intervals([], FREQ).count == 0


class FakeWidget:
    def __init__(self):
        self.handlers = {}

    def bind(self, seq, fn, add=None):
        self.handlers[seq] = fn
        return f"id{len(self.handlers)}"

    def unbind(self, seq, bid):
        self.handlers.pop(seq, None)


def test_tk_source_repeat_detection(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    clock = FakeClock()
    src = TkKeySource(clock)
    got = []
    w = FakeWidget()
    src.attach(w, got.append)
    ev = SimpleNamespace(keycode=0x41, keysym="a", char="ф")
    w.handlers["<KeyPress>"](ev)
    clock.advance(0.5)
    w.handlers["<KeyPress>"](ev)              # автоповтор: нажатие без отпускания
    w.handlers["<KeyRelease>"](ev)
    keys = [g for g in got if isinstance(g, RawKeyEvent)]
    assert [(k.is_down, k.repeat, k.vk, k.scan) for k in keys] == \
        [(True, False, 0x41, 0), (True, True, 0x41, 0), (False, False, 0x41, 0)]
    assert any(isinstance(g, CharEvent) and g.codepoint == ord("ф") for g in got)
    src.detach()
    assert w.handlers == {}


def test_dev_keysym_mapping():
    assert dev_keysym_to_vk("Cyrillic_zhe", "ж") == 0xBA
    assert dev_keysym_to_vk("a", "a") == 0x41
    assert dev_keysym_to_vk("Shift_L", "") == 0x10
    assert dev_keysym_to_vk("F5", "") == 0


@pytest.mark.skipif(sys.platform == "win32", reason="проверка для не-Windows")
def test_platform_requires_windows_or_dev(tmp_path):
    with pytest.raises(OSError):
        make_platform(CollectConfig(data_dir=str(tmp_path)))
    plat = make_platform(CollectConfig(data_dir=str(tmp_path), allow_non_windows_dev=True))
    assert plat.name == "dev" and plat.make_key_source().method == "tk"
    assert plat.protector.unprotect(plat.protector.protect(b"k")) == b"k"
