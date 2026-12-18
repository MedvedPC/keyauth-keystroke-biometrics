"""Запасная блокировка и уход с рабочего стола в реакторе."""
from keyauth.service.audit import AuditKind
from keyauth.service.reaction import Reactor


class Session:
    def __init__(self):
        self.actions = []

    def switch_to_verification_desktop(self):
        self.actions.append("switch")

    def lock_workstation(self):
        self.actions.append("lock")

    def logoff_session(self):
        self.actions.append("logoff")


class Audit:
    def __init__(self):
        self.events = []

    def emit(self, kind, **fields):
        self.events.append(kind)


def test_fallback_lock_calls_lock_workstation():
    session, audit = Session(), Audit()
    Reactor(session, audit).fallback_lock()
    assert session.actions == ["lock"]


def test_desktop_left_switches_back_and_logs():
    session, audit = Session(), Audit()
    Reactor(session, audit).on_desktop_left()
    assert session.actions == ["switch"]
    assert audit.events == [AuditKind.DESKTOP_LEFT]


def test_agent_exit_logs_off():
    session, audit = Session(), Audit()
    Reactor(session, audit).on_agent_exit()
    assert session.actions == ["logoff"]
    assert audit.events == [AuditKind.AGENT_EXIT, AuditKind.SESSION_LOGOFF]


class SwitchSession(Session):
    def __init__(self, result):
        super().__init__()
        self._result = result

    def switch_to_verification_desktop(self):
        self.actions.append("switch")
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


def test_reverify_passed_does_not_log_off():
    session, audit = SwitchSession(True), Audit()
    Reactor(session, audit).lock_station()
    assert session.actions == ["switch"]
    assert audit.events == [AuditKind.STATION_LOCKED]


def test_reverify_failed_logs_off():
    session, audit = SwitchSession(False), Audit()
    Reactor(session, audit).lock_station()
    assert session.actions == ["switch", "logoff"]
    assert audit.events == [AuditKind.STATION_LOCKED, AuditKind.SESSION_LOGOFF]


def test_lock_station_screen_failure_uses_fallback_lock_and_logoff():
    session, audit = SwitchSession(RuntimeError("экран не показан")), Audit()
    Reactor(session, audit).lock_station()
    assert session.actions == ["switch", "lock", "logoff"]
    assert audit.events == [AuditKind.STATION_LOCKED, AuditKind.SESSION_LOGOFF]
