"""Платформозависимые интерфейсы (целевая ОС — Windows 10/11).

Реализация Windows — через WinAPI (инкремент 3); Linux — заглушка (задел).
Пакет назван platform_ с подчёркиванием, чтобы не перекрывать стандартный
модуль platform.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable, Optional

from ..events import KeyEvent


class KeyboardHook(ABC):
    """Низкоуровневый перехват клавиатуры (WH_KEYBOARD_LL).

    Код клавиши отображается в класс сразу в обработчике; наружу выдаётся
    KeyEvent без кода клавиши. Флаг LLKHF_INJECTED пробрасывается как injected.
    """

    @abstractmethod
    def start(self, on_event: Callable[[KeyEvent], None]) -> None: ...

    @abstractmethod
    def stop(self) -> None: ...


class SessionController(ABC):
    @abstractmethod
    def verify_windows_password(self, username: str, password: str) -> bool:
        """Проверка пароля учётной записи Windows (LogonUserW); пароль не хранится."""

    @abstractmethod
    def account_sid(self, username: str) -> Optional[str]:
        """SID учётной записи в строковой форме (LookupAccountNameW); None, если
        учётная запись не найдена. Служба сверяет его с владельцем шаблона."""

    @abstractmethod
    def switch_to_verification_desktop(self) -> None: ...

    @abstractmethod
    def lock_workstation(self) -> None:
        """Запасной путь при аварии процесса экрана проверки."""

    @abstractmethod
    def logoff_session(self) -> None: ...


class VerificationScreenLauncher(ABC):
    @abstractmethod
    def launch_in_user_session(self, session_id: int) -> None:
        """Запуск процесса экрана проверки в сеансе пользователя
        (CreateProcessAsUserW с токеном SYSTEM)."""


class HighResClock(ABC):
    """Высокоточные отметки времени (QueryPerformanceCounter)."""

    @abstractmethod
    def now_ticks(self) -> int: ...

    @abstractmethod
    def frequency(self) -> int: ...
