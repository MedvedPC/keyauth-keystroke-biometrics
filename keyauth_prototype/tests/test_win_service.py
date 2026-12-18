"""Обёртка службы: цикл runtime и консольный запуск."""
import threading
import time

from keyauth.service.win_service import ServiceFramework, run_runtime


class Runtime:
    def __init__(self):
        self.calls = []

    def start(self):
        self.calls.append("start")

    def tick(self):
        self.calls.append("tick")

    def end_session(self):
        self.calls.append("end")


def test_run_runtime_ticks_and_ends():
    rt = Runtime()
    stop = threading.Event()
    threading.Thread(target=lambda: (time.sleep(0.05), stop.set()), daemon=True).start()
    run_runtime(rt, stop, interval_s=0.01)
    assert rt.calls[0] == "start"
    assert "tick" in rt.calls
    assert rt.calls[-1] == "end"


def test_console_mode_runs_and_stops():
    seen = []
    fw = ServiceFramework("test", lambda stop: (seen.append("run"), stop.wait(0.05)))
    fw.run_console()
    assert seen == ["run"]


def test_session_change_callback_passes_session_id():
    import ctypes
    from ctypes import wintypes

    class Notification(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("dwSessionId", wintypes.DWORD)]

    seen = []
    fw = ServiceFramework("test", lambda stop: None,
                          on_session_change=lambda t, s: seen.append((t, s)))
    note = Notification(ctypes.sizeof(Notification), 7)
    fw._handler(0x000E, 5, ctypes.cast(ctypes.byref(note), ctypes.c_void_p).value, None)
    assert seen == [(5, 7)]
    # чужие управляющие коды не дергают обратный вызов
    fw._handler(4, 0, None, None)
    assert seen == [(5, 7)]
