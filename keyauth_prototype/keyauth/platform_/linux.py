"""Заглушки платформенного слоя для Linux (задел).

Целевая ОС рабочих станций — Windows 10/11; Linux-реализация не входит в объём
работ и предоставляется как задел за абстрактными интерфейсами. Методы
поднимают NotImplementedError, чтобы случайный запуск на Linux не выдавал
ложную работоспособность.
"""
from __future__ import annotations

from typing import Callable, Optional

from ..events import KeyEvent
from .interface import (
    HighResClock, KeyboardHook, SessionController, VerificationScreenLauncher,
)

_MSG = "платформенный слой для Linux не реализован (задел)"


class LinuxKeyboardHook(KeyboardHook):
    def start(self, on_event: Callable[[KeyEvent], None]) -> None:
        raise NotImplementedError(_MSG)

    def stop(self) -> None:
        raise NotImplementedError(_MSG)


class LinuxSessionController(SessionController):
    def verify_windows_password(self, username: str, password: str) -> bool:
        raise NotImplementedError(_MSG)

    def account_sid(self, username: str) -> Optional[str]:
        raise NotImplementedError(_MSG)

    def switch_to_verification_desktop(self) -> None:
        raise NotImplementedError(_MSG)

    def lock_workstation(self) -> None:
        raise NotImplementedError(_MSG)

    def logoff_session(self) -> None:
        raise NotImplementedError(_MSG)


class LinuxVerificationScreenLauncher(VerificationScreenLauncher):
    def launch_in_user_session(self, session_id: int) -> None:
        raise NotImplementedError(_MSG)
