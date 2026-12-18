"""Фейковые платформенные реализации для тестов и автономного запуска.

Позволяют прогнать весь поток станции без Windows: управляемые часы, хук,
контроллер сеанса и защищённое хранилище ключа (без реальной защиты).
"""
from __future__ import annotations

from typing import Callable, Optional

from ..crypto.interface import SecureKeyStore
from ..events import KeyEvent
from .interface import HighResClock, KeyboardHook, SessionController


class FakeClock(HighResClock):
    def __init__(self, frequency: int = 10_000_000) -> None:
        self._freq = frequency
        self._ticks = 0

    def now_ticks(self) -> int:
        return self._ticks

    def advance_seconds(self, seconds: float) -> None:
        self._ticks += int(seconds * self._freq)

    def frequency(self) -> int:
        return self._freq


class FakeKeyboardHook(KeyboardHook):
    def __init__(self) -> None:
        self._cb: Optional[Callable[[KeyEvent], None]] = None
        self.running = False

    def start(self, on_event: Callable[[KeyEvent], None]) -> None:
        self._cb = on_event
        self.running = True

    def stop(self) -> None:
        self.running = False

    def emit(self, event: KeyEvent) -> None:
        if self._cb is None:
            raise RuntimeError("хук не запущен")
        self._cb(event)


class FakeSessionController(SessionController):
    """Запоминает действия, принимает заранее заданные пароли и сопоставляет
    имена учётных записей с SID."""

    def __init__(self, valid: Optional[dict[str, str]] = None,
                 sids: Optional[dict[str, str]] = None) -> None:
        self._valid = valid or {}
        self._sids = sids or {}
        self.actions: list[str] = []

    def verify_windows_password(self, username: str, password: str) -> bool:
        return self._valid.get(username) == password

    def account_sid(self, username: str) -> Optional[str]:
        return self._sids.get(username)

    def switch_to_verification_desktop(self) -> None:
        self.actions.append("switch_to_verification_desktop")

    def lock_workstation(self) -> None:
        self.actions.append("lock_workstation")

    def logoff_session(self) -> None:
        self.actions.append("logoff_session")


class IdentityKeyStore(SecureKeyStore):
    """Хранилище ключа без защиты — только для тестов (на станции — DPAPI)."""

    def protect(self, secret: bytes) -> bytes:
        return b"PLAIN:" + secret

    def unprotect(self, blob: bytes) -> bytes:
        if not blob.startswith(b"PLAIN:"):
            raise ValueError("повреждённый блок ключа")
        return blob[len(b"PLAIN:"):]
