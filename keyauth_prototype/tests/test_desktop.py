"""Рабочий стол Windows: имя входного стола, создание и закрытие (без switch)."""
import os
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="только Windows")

from keyauth.platform_.windows.desktop import (  # noqa: E402
    DesktopSwitchHook, close_desktop, create_desktop, current_input_desktop_name,
    current_session_id, desktop_exists,
)


def test_input_desktop_name():
    name = current_input_desktop_name()
    assert name and isinstance(name, str)


def test_current_session_id():
    assert current_session_id() >= 1


def test_default_desktop_exists():
    assert desktop_exists("Default")


def test_create_and_close_desktop():
    name = f"keyauth_test_{os.getpid()}"
    h = create_desktop(name, system_only=False)
    try:
        assert h and desktop_exists(name)
    finally:
        close_desktop(h)
    assert not desktop_exists(name)


def test_watchdog_returns_to_verification_desktop(monkeypatch):
    import threading
    import time

    from keyauth.platform_.windows import desktop as d

    calls = []
    monkeypatch.setattr(d, "current_input_desktop_name", lambda: "Default")
    monkeypatch.setattr(d, "switch_to_desktop", lambda name: calls.append(name))
    stop = threading.Event()
    wd = d.DesktopWatchdog("keyauth_verify", stop, interval_s=0.01)
    wd.start()
    time.sleep(0.05)
    stop.set()
    wd.join(timeout=1)
    assert calls and calls[0] == "keyauth_verify"
    assert wd.leaves >= 1


def test_auto_return_switches_back(monkeypatch):
    import time

    from keyauth.platform_.windows import desktop as d

    calls = []
    monkeypatch.setattr(d, "switch_to_desktop", lambda name: calls.append(name))
    timer = d.AutoReturn("Default", 0.01)
    time.sleep(0.05)
    timer.cancel()
    assert calls == ["Default"]


def test_switch_hook_lifecycle():
    hook = DesktopSwitchHook()
    hook.start()
    assert hook.is_alive()
    hook.stop()
    hook.join(timeout=2)
    assert not hook.is_alive()
    assert hook.events >= 0
