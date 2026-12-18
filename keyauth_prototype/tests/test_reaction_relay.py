"""Канал реакции: служба ↔ процесс-исполнитель в сеансе пользователя."""
import socket
import threading

import pytest

from keyauth.platform_.windows.desktop import DesktopError
from keyauth.platform_.windows.reaction_protocol import (
    MAX_LINE_BYTES, RelayProtocolError, encode_message, read_message,
    write_message,
)
from keyauth.platform_.windows.reaction_relay import (
    UserSessionScreenRelay, worker_command,
)
from keyauth.platform_.windows.screen_protocol import ScreenDecision

import io


def _opts(command):
    out = {}
    for item in command[2:]:
        key, _, value = item.partition("=")
        out[key] = value
    return out


class FakeWorker(threading.Thread):
    """Заменитель reaction_worker: подключается к каналу и говорит по протоколу."""

    def __init__(self, port, token, responses):
        super().__init__(daemon=True)
        self._port = port
        self._token = token
        self._responses = list(responses)
        self.decisions = []
        self.request = None
        self.error = None

    def run(self):
        try:
            sock = socket.create_connection(("127.0.0.1", self._port), timeout=10)
            stream = sock.makefile("rwb", buffering=0)
            stream.write((self._token + "\n").encode("utf-8"))
            stream.flush()
            self.request = read_message(stream)
            for response in self._responses:
                write_message(stream, response)
                self.decisions.append(read_message(stream))
            write_message(stream, {"type": "result", "leaves": 0, "error": ""})
            stream.close()
            sock.close()
        except Exception as exc:  # noqa: BLE001 — поток не должен молча висеть
            self.error = exc


def _launcher(workers):
    def launch(command, desktop, cwd, session_id):
        opts = _opts(command)
        port = int(opts["--connect"].rsplit(":", 1)[1])
        token = opts["--token"]
        worker = FakeWorker(port, token, [
            {"type": "response", "password": "pw",
             "key_times": [[100.0, 100.08], [100.25, 100.33]],
             "defect": False, "injected": False}])
        workers.append(worker)
        worker.start()
        return 0
    return launch


def test_worker_command_values_with_equals():
    cmd = worker_command("pythonw.exe", 50123, "-abc_123", 1, 180.0)
    assert cmd[0] == "pythonw.exe" and cmd[1] == "-m"
    opts = _opts(cmd)
    assert opts["--connect"] == "127.0.0.1:50123"
    assert opts["--token"] == "-abc_123"
    assert opts["--session-id"] == "1"
    assert opts["--timeout"] == "180.0"


def test_protocol_roundtrip_and_limits():
    buf = io.BytesIO()
    write_message(buf, {"type": "decision", "accepted": True, "message": "ok"})
    buf.seek(0)
    assert read_message(buf) == {"type": "decision", "accepted": True, "message": "ok"}
    with pytest.raises(RelayProtocolError):
        encode_message({"no_type": 1})
    with pytest.raises(RelayProtocolError):
        encode_message({"type": "x", "data": "a" * MAX_LINE_BYTES})


def test_relay_accept_passes_response_to_verifier():
    workers = []
    seen = []

    def verifier(resp):
        seen.append(resp)
        return ScreenDecision(True, "Проверка пройдена.")

    relay = UserSessionScreenRelay(1, verifier, timeout_s=5.0,
                                   launcher=_launcher(workers))
    result = relay.run("vboxuser", attempt=1, max_attempts=1)
    workers[0].join(timeout=5)
    assert workers[0].error is None
    assert workers[0].request["type"] == "request"
    assert workers[0].request["username"] == "vboxuser"
    assert workers[0].request["max_attempts"] == 1
    assert result.decision is not None and result.decision.accepted
    assert result.error == ""
    assert len(seen) == 1 and seen[0].password == "pw"
    assert workers[0].decisions[0]["accepted"] is True


def test_relay_reject_returns_rejected_decision():
    workers = []

    def verifier(resp):
        return ScreenDecision(False, "Ритм не соответствует.")

    relay = UserSessionScreenRelay(1, verifier, timeout_s=5.0,
                                   launcher=_launcher(workers))
    result = relay.run("vboxuser", attempt=1, max_attempts=1)
    workers[0].join(timeout=5)
    assert result.decision is not None and not result.decision.accepted
    assert workers[0].decisions[0]["accepted"] is False


def test_relay_worker_not_connected_raises():
    relay = UserSessionScreenRelay(
        1, lambda resp: ScreenDecision(True, "ok"), timeout_s=1.0,
        connect_timeout_s=0.3, launcher=lambda *args: 0)
    with pytest.raises(DesktopError):
        relay.run("vboxuser")
