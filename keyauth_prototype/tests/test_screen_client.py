"""Клиент процесса экрана: обмен запрос/ответ/решение через канал."""
import sys

from keyauth.platform_.windows.screen_client import ScreenProcessClient
from keyauth.platform_.windows.screen_protocol import (
    ScreenDecision, ScreenRequest, ScreenResponse,
)

CHILD = r'''
import sys
from keyauth.platform_.windows.screen_protocol import (
    ScreenRequest, ScreenResponse, read_message, write_message,
)
req = read_message(sys.stdin.buffer)
assert isinstance(req, ScreenRequest)
for password in ("wrong-password", "test-password"):
    write_message(sys.stdout.buffer, ScreenResponse(password, [[1.0, 1.1]]))
    decision = read_message(sys.stdin.buffer)
    if decision.accepted:
        break
'''


def test_client_two_attempts():
    verifier_calls = []

    def verifier(resp: ScreenResponse) -> ScreenDecision:
        verifier_calls.append(resp.password)
        return ScreenDecision(resp.password == "test-password",
                              "ok" if resp.password == "test-password" else "no")

    client = ScreenProcessClient([sys.executable, "-c", CHILD], timeout_s=20)
    try:
        decision = client.verify(ScreenRequest("user", 1, 3), verifier)
    finally:
        client.close()
    assert decision.accepted
    assert verifier_calls == ["wrong-password", "test-password"]


def test_client_child_exits_without_response():
    child = "import sys; sys.stdin.read(1); sys.exit(3)"
    client = ScreenProcessClient([sys.executable, "-c", child], timeout_s=20)
    try:
        try:
            client.verify(ScreenRequest("user"), lambda r: ScreenDecision(True))
        except Exception as exc:  # noqa: BLE001 — проверяем тип и сообщение
            assert "экран не ответил" in str(exc) or "канал" in str(exc)
        else:
            raise AssertionError("ожидалась ошибка канала")
    finally:
        client.close()
