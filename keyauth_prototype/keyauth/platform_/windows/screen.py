"""Запуск процесса экрана проверки в сеансе пользователя.

Экран проверки — отдельный процесс SYSTEM, запускаемый службой в сеансе
пользователя (CreateProcessAsUserW с токеном SYSTEM и заменой идентификатора
сеанса), по аналогии с окном подтверждения UAC. Процесс создаёт собственный
рабочий стол с доступом только для SYSTEM, переключает на него сеанс и рисует
окно ввода пароля; пароль и тайминги берутся из событий собственного окна,
передаются службе по отдельному именованному каналу и затираются после
проверки.

Реализовано и проверено на стенде без SYSTEM: окно на текущем рабочем столе
(`start_on_current_desktop`), отдельный рабочий стол `keyauth_verify` и
экран в нём (`DesktopScreenSession`), сторож и авто-возврат. Запуск от SYSTEM
(`launch_process(system=True)`) реализован, но требует прав администратора и
проверяется на отдельном стенде; без прав корректно отказывает. Поведение
`Ctrl+Alt+Del`, `SendInput` и `LockWorkStation` остаётся на стенд.
"""
from __future__ import annotations

from ..interface import VerificationScreenLauncher
from ._winbase import ensure_windows


class WindowsVerificationScreenLauncher(VerificationScreenLauncher):
    def __init__(self) -> None:
        ensure_windows()

    def start_on_current_desktop(self, timeout_s: float = 120.0):
        """Безопасный режим: окно на текущем рабочем столе, без SYSTEM.

        Возвращает клиент процесса экрана; служба вызывает ``verify`` и
        передаёт проверку пароля и таймингов. Отдельный рабочий стол и токен
        SYSTEM — следующий шаг, метод ``launch_in_user_session``.
        """
        from .screen_client import ScreenProcessClient
        return ScreenProcessClient.default(timeout_s=timeout_s)

    def session(self, system: bool = False, timeout_s: float = 60.0):
        """Сеанс экрана на отдельном рабочем столе (см. screen_session)."""
        from .screen_session import DesktopScreenSession
        return DesktopScreenSession(system=system, timeout_s=timeout_s)

    def launch_in_user_session(self, session_id: int) -> None:
        # Шаги (реализуются и проверяются на целевой ОС):
        #   1. Получить токен SYSTEM, продублировать, SetTokenInformation —
        #      заменить TokenSessionId на session_id.
        #   2. CreateDesktopW("keyauth_verify") с DACL только для SYSTEM.
        #   3. CreateProcessAsUserW: lpDesktop = "keyauth_verify", путь к
        #      процессу экрана проверки; передать имя именованного канала.
        #   4. SwitchDesktop на созданный рабочий стол.
        raise NotImplementedError(
            "запуск экрана проверки реализуется и проверяется на целевой ОС")
