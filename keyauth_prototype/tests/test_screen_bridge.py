"""Решение экрана по исходу проверки службы."""
import pytest

from keyauth.platform_.windows.screen_session import screen_command, screen_decision
from keyauth.service.login import LoginDecision


@pytest.mark.parametrize("decision", list(LoginDecision))
def test_every_decision_maps(decision):
    out = screen_decision(decision)
    assert isinstance(out.accepted, bool)
    assert out.message
    assert out.accepted is (decision is LoginDecision.ACCEPT)


def test_accept_and_reject_text():
    assert screen_decision(LoginDecision.ACCEPT).accepted
    assert "пройдена" in screen_decision(LoginDecision.ACCEPT).message.lower()
    assert not screen_decision(LoginDecision.REPLAY).accepted


def test_screen_command_token_starting_with_dash():
    """Токен base64url может начинаться с '-': значение передаётся через '='."""
    cmd = screen_command("pythonw.exe", 50123, "-abc_DEF", "vboxuser", 1, 1)
    assert "--token=-abc_DEF" in cmd
    assert "--connect=127.0.0.1:50123" in cmd
    assert "--username=vboxuser" in cmd
    assert "--attempt=1" in cmd and "--max-attempts=1" in cmd
    assert "--no-guard" not in cmd


def test_screen_command_no_guard():
    cmd = screen_command("pythonw.exe", 1, "tok", "u", 1, 3, injection_guard=False)
    assert cmd[-1] == "--no-guard"
