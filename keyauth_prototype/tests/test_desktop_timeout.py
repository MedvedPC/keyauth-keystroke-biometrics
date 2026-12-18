"""Вариант 1 защиты от Ctrl+Alt+Del: тайм-аут отсутствия на столе проверки.

Проверяются: настройка тайм-аута в Config, сторож рабочего стола (уход на
Winlogon, возврат с Default, однократность событий), реактор (аудит и
завершение сеанса без дублирования), координатор станции и канал реакции
(событие desktop_timeout).
"""
import socket
import threading
import time

import numpy as np
import pytest

from keyauth.config import Config
from keyauth.platform_.windows import desktop as desktop_mod
from keyauth.platform_.windows.reaction_protocol import read_message, write_message
from keyauth.platform_.windows.reaction_relay import (
    RelayResult, UserSessionScreenRelay,
)
from keyauth.platform_.windows.screen_protocol import ScreenDecision
from keyauth.platform_.windows.session import WindowsSessionController
from keyauth.service.audit import AuditKind, InMemoryAuditLog
from keyauth.service.reaction import Reactor

from test_service_station import _build_station


# --- Config ---------------------------------------------------------------

def test_config_desktop_left_timeout_default_and_roundtrip():
    cfg = Config.default()
    assert cfg.desktop_left_timeout_s == 45.0
    data = cfg.to_dict()
    assert data["desktop_left_timeout_s"] == 45.0
    assert Config.from_dict(data).desktop_left_timeout_s == 45.0
    assert Config.from_dict({"desktop_left_timeout_s": 12}).desktop_left_timeout_s == 12.0
    with pytest.raises(ValueError):
        Config(desktop_left_timeout_s=0)
    with pytest.raises(ValueError):
        Config.from_dict({"desktop_left_timeout_s": "быстро"})
    with pytest.raises(ValueError):
        Config.from_dict({"desktop_left_timeout_s": True})


# --- Сторож рабочего стола -------------------------------------------------

def test_watchdog_winlogon_leave_once_and_timeout_once(monkeypatch):
    calls = {"leave": 0, "timeout": 0, "switch": []}
    monkeypatch.setattr(desktop_mod, "current_input_desktop_name", lambda: "Winlogon")
    monkeypatch.setattr(desktop_mod, "switch_to_desktop",
                        lambda name: calls["switch"].append(name))
    stop = threading.Event()
    wd = desktop_mod.DesktopWatchdog(
        "keyauth_verify", stop, interval_s=0.01,
        on_leave=lambda: calls.__setitem__("leave", calls["leave"] + 1),
        on_timeout=lambda: calls.__setitem__("timeout", calls["timeout"] + 1),
        left_timeout_s=0.05)
    wd.start()
    time.sleep(0.3)
    stop.set()
    wd.join(timeout=1)
    assert calls["leave"] == 1          # DESKTOP_LEFT без повторов
    assert calls["timeout"] == 1        # тайм-аут срабатывает один раз
    assert wd.leaves == 1 and wd.timeouts == 1
    assert calls["switch"] == []        # с Winlogon не переключаем


def test_watchdog_returns_to_verify_desktop_after_default(monkeypatch):
    current = {"name": "Winlogon"}
    calls = {"leave": 0, "timeout": 0, "switch": []}
    monkeypatch.setattr(desktop_mod, "current_input_desktop_name",
                        lambda: current["name"])
    monkeypatch.setattr(desktop_mod, "switch_to_desktop",
                        lambda name: calls["switch"].append(name))
    stop = threading.Event()
    wd = desktop_mod.DesktopWatchdog(
        "keyauth_verify", stop, interval_s=0.01,
        on_leave=lambda: calls.__setitem__("leave", calls["leave"] + 1),
        on_timeout=lambda: calls.__setitem__("timeout", calls["timeout"] + 1),
        left_timeout_s=5.0)
    wd.start()
    time.sleep(0.08)
    assert calls["switch"] == [] and calls["timeout"] == 0
    # Пользователь отпустил защищённый стол (Esc) — вернулся Default.
    current["name"] = "Default"
    deadline = time.time() + 1.0
    while time.time() < deadline and not calls["switch"]:
        time.sleep(0.01)
    stop.set()
    wd.join(timeout=1)
    assert calls["switch"][0] == "keyauth_verify"
    assert calls["leave"] == 1          # уход зафиксирован один раз
    assert calls["timeout"] == 0        # тайм-аут не истёк


# --- Реактор: аудит и завершение сеанса ------------------------------------

class _Session:
    def __init__(self):
        self.actions = []

    def switch_to_verification_desktop(self):
        self.actions.append("switch")

    def lock_workstation(self):
        self.actions.append("lock")

    def logoff_session(self):
        self.actions.append("logoff")


class _Audit:
    def __init__(self):
        self.records = []

    def emit(self, kind, **fields):
        self.records.append((kind, fields))


def test_reactor_desktop_timeout_audits_and_logs_off():
    session, audit = _Session(), _Audit()
    Reactor(session, audit).on_desktop_timeout()
    assert session.actions == ["logoff"]
    assert [k for k, _ in audit.records] == [
        AuditKind.DESKTOP_LEFT, AuditKind.SESSION_LOGOFF]
    assert audit.records[0][1].get("reason") == "timeout"
    assert audit.records[1][1].get("reason") == "desktop_left_timeout"


def test_reactor_lock_station_after_timeout_does_not_repeat_logoff():
    session, audit = _Session(), _Audit()
    reactor = Reactor(session, audit)

    def switch_and_timeout():
        session.actions.append("switch")
        reactor.on_desktop_timeout()
        raise RuntimeError("канал реакции закрыт без результата")

    session.switch_to_verification_desktop = switch_and_timeout
    reactor.lock_station()
    assert session.actions == ["switch", "logoff"]
    kinds = [k for k, _ in audit.records]
    assert kinds == [AuditKind.STATION_LOCKED, AuditKind.DESKTOP_LEFT,
                     AuditKind.SESSION_LOGOFF]


# --- Координатор станции ---------------------------------------------------

def test_station_on_desktop_timeout_logs_off_and_audits():
    rng = np.random.default_rng(120)
    svc, audit, session, *_ = _build_station(rng)
    svc.on_desktop_timeout()
    assert "logoff_session" in session.actions
    assert audit.count(AuditKind.DESKTOP_LEFT) == 1
    assert audit.count(AuditKind.SESSION_LOGOFF) == 1
    logoff = [e for e in audit.events if e.kind is AuditKind.SESSION_LOGOFF][0]
    assert logoff.fields.get("reason") == "desktop_left_timeout"


# --- Контроллер сеанса: обработчик и запасной путь --------------------------

def _bare_controller():
    ctrl = WindowsSessionController.__new__(WindowsSessionController)
    ctrl._desktop_left_timeout_s = 12.0
    ctrl._desktop_timeout_handler = None
    ctrl._audit = InMemoryAuditLog()
    ctrl._log = None
    return ctrl


def test_controller_desktop_timeout_prefers_handler():
    ctrl = _bare_controller()
    seen = []
    ctrl.set_desktop_timeout_handler(lambda: seen.append("handler"))
    ctrl._on_desktop_timeout(1)
    assert seen == ["handler"]
    assert ctrl._audit.events == []


def test_controller_desktop_timeout_without_handler_logs_off():
    ctrl = _bare_controller()
    calls = []
    ctrl._logoff_session_id = lambda sid: calls.append(sid)
    ctrl._on_desktop_timeout(1)
    assert calls == [1]
    kinds = [e.kind for e in ctrl._audit.events]
    assert kinds == [AuditKind.DESKTOP_LEFT, AuditKind.SESSION_LOGOFF]
    assert ctrl._audit.events[1].fields.get("reason") == "desktop_left_timeout"


# --- Вход по уведомлению: повтор, если экран не успел показаться ----------------

def _login_controller(calls, results):
    ctrl = WindowsSessionController.__new__(WindowsSessionController)
    ctrl._reverify = lambda *a: None
    ctrl._username = "vboxuser"
    ctrl._user_sid = ""
    ctrl._desktop_timeout_handler = None
    ctrl._desktop_timed_out = False
    ctrl._log = None
    ctrl.last_reverify = None
    ctrl.session_username = lambda sid: "vboxuser"
    ctrl._log_line = lambda m: None
    ctrl.logoffs = []
    ctrl._logoff_session_id = lambda sid: ctrl.logoffs.append(sid)

    def fake_run(session_id, username, *, attempt=1, max_attempts=1,
                 log_prefix="реакция"):
        calls.append((session_id, username, log_prefix))
        result = results[min(len(calls) - 1, len(results) - 1)]
        if isinstance(result, Exception):
            raise result
        return result

    ctrl._run_screen = fake_run
    return ctrl


def test_verify_session_logon_retries_when_screen_not_shown(monkeypatch):
    from keyauth.platform_.windows import session as session_mod
    monkeypatch.setattr(session_mod.time, "sleep", lambda _s: None)
    calls = []
    results = [
        RelayResult(None, 0, 0.1, "DesktopError: SwitchDesktop(keyauth_verify)"),
        RelayResult(ScreenDecision(True, "Проверка пройдена."), 0, 0.2, ""),
    ]
    ctrl = _login_controller(calls, results)
    assert ctrl.verify_session_logon(2) is True
    assert len(calls) == 2 and calls[0][2] == "вход"
    assert ctrl.logoffs == []


def test_verify_session_logon_no_retry_after_desktop_timeout(monkeypatch):
    from keyauth.platform_.windows import session as session_mod
    monkeypatch.setattr(session_mod.time, "sleep", lambda _s: None)
    calls = []
    ctrl = _login_controller(calls, [RelayResult(None, 0, 0.1, "канал закрыт")])
    original_run = ctrl._run_screen

    def run_and_timeout(session_id, username, **kwargs):
        ctrl._desktop_timed_out = True
        return original_run(session_id, username, **kwargs)

    ctrl._run_screen = run_and_timeout
    assert ctrl.verify_session_logon(2) is False
    assert len(calls) == 1
    assert ctrl.logoffs == [2]


# --- Канал реакции: событие desktop_timeout --------------------------------

class _EventWorker(threading.Thread):
    def __init__(self, port, token):
        super().__init__(daemon=True)
        self._port = port
        self._token = token
        self.request = None
        self.error = None

    def run(self):
        try:
            sock = socket.create_connection(("127.0.0.1", self._port), timeout=10)
            stream = sock.makefile("rwb", buffering=0)
            stream.write((self._token + "\n").encode("utf-8"))
            stream.flush()
            self.request = read_message(stream)
            write_message(stream, {"type": "event", "kind": "desktop_left"})
            write_message(stream, {"type": "event", "kind": "desktop_timeout"})
            write_message(stream, {"type": "result", "leaves": 1,
                                   "timeouts": 1, "error": ""})
            stream.close()
            sock.close()
        except Exception as exc:  # noqa: BLE001 — поток не должен молча висеть
            self.error = exc


def test_relay_forwards_desktop_timeout_event_and_timeout_setting():
    workers = []
    events = []

    def launch(command, desktop, cwd, session_id):
        opts = {}
        for item in command[2:]:
            key, _, value = item.partition("=")
            opts[key] = value
        port = int(opts["--connect"].rsplit(":", 1)[1])
        worker = _EventWorker(port, opts["--token"])
        workers.append(worker)
        worker.start()
        return 0

    relay = UserSessionScreenRelay(
        1, lambda resp: None, timeout_s=5.0, on_event=events.append,
        desktop_left_timeout_s=12.0, launcher=launch)
    result = relay.run("vboxuser", attempt=1, max_attempts=1)
    workers[0].join(timeout=5)
    assert workers[0].error is None
    assert workers[0].request["desktop_left_timeout_s"] == 12.0
    assert events == ["desktop_left", "desktop_timeout"]
    assert result.decision is None
