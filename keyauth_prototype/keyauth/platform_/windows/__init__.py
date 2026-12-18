"""Платформенная реализация для Windows 10/11.

ВНИМАНИЕ. Код этого пакета использует WinAPI через ctypes и исполняется только
на Windows. В окружении разработки (Linux) он не выполнялся и не покрыт
автотестами — подлежит проверке на целевой ОС (см. «Открытые вопросы»
project_context.md). Модули импортируются и на других ОС (ctypes загружается
лениво при создании объектов), но вызов на не-Windows поднимает ошибку.

Состав: часы QueryPerformanceCounter (clock), проверка пароля и управление
сеансом/рабочим столом (session), хранилище ключа DPAPI (keystore), хук
WH_KEYBOARD_LL (hook), запуск процесса экрана проверки (screen).
"""
from .clock import WindowsHighResClock
from .keystore import DpapiKeyStore
from .hook import WindowsKeyboardHook
from .session import WindowsSessionController
from .screen import WindowsVerificationScreenLauncher
from .screen_session import DesktopScreenSession, DesktopScreenResult
from .screen_client import ScreenProcessClient, ScreenProcessError
from .screen_protocol import ScreenDecision, ScreenRequest, ScreenResponse

__all__ = [
    "WindowsHighResClock", "DpapiKeyStore", "WindowsKeyboardHook",
    "WindowsSessionController", "WindowsVerificationScreenLauncher",
    "ScreenProcessClient", "ScreenProcessError",
    "ScreenRequest", "ScreenResponse", "ScreenDecision",
    "DesktopScreenSession", "DesktopScreenResult",
]
