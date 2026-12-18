"""Цикл службы: старт, синхронизация, пересоздание координатора."""
from keyauth.service.runtime import ServiceRuntime
from keyauth.service.sync import StartupMode, StartupResult


class FakeSync:
    def __init__(self, mode=StartupMode.NORMAL, changed=False):
        self.mode = mode
        self.changed = changed
        self.calls = []

    def startup(self):
        self.calls.append("startup")
        return StartupResult(self.mode)

    def refresh(self):
        self.calls.append("refresh")
        return self.changed

    def flush_outbox(self, outbox):
        self.calls.append("flush")

    def send_adaptation(self, buffer):
        self.calls.append("adapt")
        return {}


class FakeStation:
    def __init__(self):
        self.adaptation = object()
        self.calls = []

    def on_agent_frames(self, frames):
        self.calls.append(("frames", frames))

    def end_session(self):
        self.calls.append("end")

    def on_agent_exit(self):
        self.calls.append("exit")

    def on_session_logon(self, session_id):
        self.calls.append(("logon", session_id))

    def on_desktop_left(self):
        self.calls.append("left")


def test_normal_start_and_tick():
    sync = FakeSync()
    stations = []

    def factory():
        s = FakeStation()
        stations.append(s)
        return s

    rt = ServiceRuntime(sync, object(), factory)
    res = rt.start()
    assert res.mode is StartupMode.NORMAL
    assert len(stations) == 1
    assert rt.tick() is False
    assert sync.calls == ["startup", "refresh", "flush", "adapt"]
    assert rt.reloads == 0


def test_refresh_rebuilds_station():
    sync = FakeSync(changed=True)
    stations = []
    rt = ServiceRuntime(sync, object(), lambda: stations.append(FakeStation()) or stations[-1])
    rt.start()
    assert rt.tick() is True
    assert len(stations) == 2
    assert rt.reloads == 1


def test_not_enrolled_has_no_station():
    sync = FakeSync(mode=StartupMode.NOT_ENROLLED)
    rt = ServiceRuntime(sync, object(), lambda: (_ for _ in ()).throw(AssertionError))
    rt.start()
    assert rt.station is None
    assert rt.tick() is False
    rt.end_session()          # не должен падать


def test_end_session_sends_adaptation_and_audit():
    sync = FakeSync()
    rt = ServiceRuntime(sync, object(), FakeStation)
    rt.start()
    rt.end_session()
    assert sync.calls[-2:] == ["adapt", "flush"]
    assert "end" in rt.station.calls


def test_events_are_forwarded():
    sync = FakeSync()
    rt = ServiceRuntime(sync, object(), FakeStation)
    rt.start()
    rt.on_agent_frames([b"x"])
    rt.on_agent_exit()
    rt.on_desktop_left()
    rt.on_session_logon(7)
    assert rt.station.calls == [("frames", [b"x"]), "exit", "left", ("logon", 7)]
