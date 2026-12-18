"""Логика подклассирования окна (WindowsSubclassKeySource) на поддельном user32.

Сам WinAPI здесь не вызывается: проверяется цепочка окон, отбор сообщений по
фокусу, отсев дублей, передача исходной процедуре и восстановление при
отключении. Работа на Windows проверяется командой `keycollect selftest`.
"""
import ctypes
import sys

import pytest

from keycollect.events import CharEvent, RawKeyEvent
from keycollect.msgdecode import WM_CHAR, WM_INPUTLANGCHANGE, WM_KEYDOWN, WM_KEYUP, make_lparam


class Fn:
    def __init__(self, impl):
        self.impl = impl
        self.calls = []
        self.argtypes = None
        self.restype = None

    def __call__(self, *a):
        self.calls.append(a)
        return self.impl(*a)


class FakeUser32:
    def __init__(self):
        self.procs = {100: 1100, 200: 1200, 300: 1300}
        self.time = 1000
        parents = {100: 200, 200: 300, 300: None}
        self.SetWindowLongPtrW = Fn(self._set)
        self.GetWindowLongPtrW = Fn(lambda h, i: self.procs[h])
        self.CallWindowProcW = Fn(lambda orig, h, m, w, l: 7)
        self.DefWindowProcW = Fn(lambda h, m, w, l: 0)
        self.GetAncestor = Fn(lambda h, f: 300)
        self.GetParent = Fn(lambda h: parents[h])
        self.GetMessageTime = Fn(lambda: self.time)

    def _set(self, h, idx, ptr):
        old, self.procs[h] = self.procs[h], ptr
        return old


class FakeKernel32:
    def __init__(self):
        self.value = 5000

    def QueryPerformanceCounter(self, ref):
        ref._obj.value = self.value
        return 1


class FakeWidget:
    def __init__(self):
        self.handlers = {}

    def update_idletasks(self):
        pass

    def winfo_id(self):
        return 100

    def bind(self, seq, fn, add=None):
        self.handlers[seq] = fn
        return seq

    def unbind(self, seq, bid):
        self.handlers.pop(seq, None)


@pytest.fixture
def source(monkeypatch):
    user32, k32 = FakeUser32(), FakeKernel32()
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(ctypes, "windll", type("W", (), {"user32": user32, "kernel32": k32})(),
                        raising=False)
    from keycollect.platform_.fakes import FakeClock
    from keycollect.platform_.windows.capture import WindowsSubclassKeySource
    return WindowsSubclassKeySource(FakeClock()), user32, k32


def test_subclass_chain_and_messages(source):
    src, user32, k32 = source
    got, layouts = [], []
    w = FakeWidget()
    src.attach(w, got.append, layouts.append)
    assert set(src._orig) == {100, 200, 300}
    assert all(user32.procs[h] == src._proc_ptr for h in (100, 200, 300))
    k32.value = 777
    assert src._wndproc(300, WM_KEYDOWN, 0x41, make_lparam(0x1E)) == 7
    assert got == [RawKeyEvent(True, 0x41, 0x1E, False, False, 777)]
    assert user32.CallWindowProcW.calls[-1][0] == 1300          # передано исходной процедуре
    src._wndproc(100, WM_KEYDOWN, 0x41, make_lparam(0x1E))       # то же сообщение второй раз
    assert len(got) == 1
    user32.time += 16
    src._wndproc(300, WM_CHAR, ord("ф"), 1)
    src._wndproc(300, WM_KEYUP, 0x41, make_lparam(0x1E, previous=True, release=True))
    assert isinstance(got[1], CharEvent) and not got[2].is_down
    w.handlers["<FocusOut>"]()
    user32.time += 16
    src._wndproc(300, WM_KEYDOWN, 0x42, make_lparam(0x30))
    assert len(got) == 3                                          # без фокуса не пишется
    w.handlers["<FocusIn>"]()
    src._wndproc(300, WM_INPUTLANGCHANGE, 0, 0x04190419)
    assert layouts == [0x0419]
    src._wndproc(300, 0x000F, 0, 0)                               # WM_PAINT проходит насквозь
    assert len(got) == 3
    src.detach()
    assert user32.procs == {100: 1100, 200: 1200, 300: 1300}
    assert w.handlers == {}


def test_callback_error_does_not_break_window(source):
    src, user32, _ = source
    def boom(_ev):
        raise RuntimeError("x")
    src.attach(FakeWidget(), boom)
    assert src._wndproc(300, WM_KEYDOWN, 0x41, make_lparam(0x1E)) == 7
    assert src.errors == 1
    src.detach()
