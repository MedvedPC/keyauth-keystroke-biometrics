"""Сеанс экрана проверки на отдельном рабочем столе.

Служба создаёт рабочий стол, запускает в нём процесс экрана, переключает сеанс,
обменивается с процессом по локальному TCP-каналу (127.0.0.1, случайный порт,
одноразовый токен), проверяет пароль и тайминги и возвращает исходный рабочий
стол. Сторож возвращает сеанс при уходе с рабочего стола; таймер аварийного
возврата срабатывает, даже если экран не ответил.

В безопасном режиме (system=False) процесс запускается от текущего
пользователя; system=True требует прав администратора и токена SYSTEM.
"""
from __future__ import annotations

import hmac
import secrets
import socket
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .desktop import (
    AutoReturn, DesktopError, DesktopSwitchHook, DesktopWatchdog, close_desktop,
    create_desktop, current_input_desktop_name, desktop_exists, launch_process,
    open_desktop, switch_to_desktop, terminate_process,
)
from .screen_protocol import (
    ProtocolError, ScreenDecision, ScreenRequest, ScreenResponse,
    read_message, write_message,
)

Verifier = Callable[[ScreenResponse], ScreenDecision]
ROOT = Path(__file__).resolve().parents[3]


def _log(message: str) -> None:
    import os
    path = os.environ.get("KEYAUTH_SESSION_LOG")
    if path:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(message + "\n")
        except OSError:
            pass


def screen_decision(decision) -> ScreenDecision:
    """Переводит LoginDecision службы в решение экрана (без утечки деталей)."""
    from ...service.login import LoginDecision
    messages = {
        LoginDecision.ACCEPT: (True, "Проверка пройдена."),
        LoginDecision.RETRY: (False, "Повторите ввод."),
        LoginDecision.WRONG_PASSWORD: (False, "Неверный пароль."),
        LoginDecision.RITM_REJECT: (False, "Ритм не соответствует."),
        LoginDecision.REPLAY: (False, "Обнаружен повтор ввода."),
        LoginDecision.ACCOUNT_LOCKED: (False, "Учётная запись заблокирована."),
        LoginDecision.REREGISTRATION_REQUIRED: (False, "Требуется повторная регистрация."),
        LoginDecision.ACCOUNT_MISMATCH: (False, "Учётная запись не совпадает."),
        LoginDecision.UNAVAILABLE: (False, "Проверка недоступна."),
    }
    accepted, text = messages.get(decision, (False, "Проверка не пройдена."))
    return ScreenDecision(accepted, text)


@dataclass
class DesktopScreenResult:
    decision: Optional[ScreenDecision]
    leaves: int
    elapsed_s: float
    timeouts: int = 0


def screen_command(python: str, port: int, token: str, username: str,
                   attempt: int, max_attempts: int,
                   injection_guard: bool = True) -> list[str]:
    """Команда запуска процесса экрана на отдельном рабочем столе.

    Значения параметров передаются в форме ``--name=value``: одноразовый
    токен канала — base64url и может начинаться с '-', а отдельным
    аргументом argparse принял бы его за неизвестный ключ и экран не
    запускался бы (найдено на стенде 16.12.2026).
    """
    cmd = [python, "-m", "keyauth.platform_.windows.screen_process",
           f"--connect=127.0.0.1:{port}", f"--token={token}",
           f"--username={username}", f"--attempt={attempt}",
           f"--max-attempts={max_attempts}"]
    if not injection_guard:
        cmd.append("--no-guard")
    return cmd


class DesktopScreenSession:
    def __init__(self, desktop: str = "keyauth_verify", system: bool = False,
                 timeout_s: float = 60.0, python: Optional[str] = None,
                 on_failure: Optional[Callable[[], None]] = None,
                 session_id: Optional[int] = None,
                 desktop_system_only: Optional[bool] = None,
                 injection_guard: bool = True,
                 extra_command: Optional[list[str]] = None,
                 on_desktop_left: Optional[Callable[[], None]] = None,
                 on_desktop_timeout: Optional[Callable[[], None]] = None,
                 desktop_left_timeout_s: Optional[float] = None) -> None:
        self.desktop = desktop
        self.system = system
        self.timeout_s = timeout_s
        self.on_failure = on_failure
        self.on_desktop_left = on_desktop_left
        self.on_desktop_timeout = on_desktop_timeout
        self.desktop_left_timeout_s = desktop_left_timeout_s
        self.session_id = session_id
        self.desktop_system_only = (system if desktop_system_only is None
                                    else desktop_system_only)
        self.injection_guard = injection_guard
        self.extra_command = extra_command
        if python is None:
            candidate = Path(sys.executable).with_name("pythonw.exe")
            self.python = str(candidate) if candidate.exists() else sys.executable
        else:
            self.python = python

    def _ensure_desktop(self):
        if desktop_exists(self.desktop):
            h = open_desktop(self.desktop)
            if h:
                return h
        return create_desktop(self.desktop, system_only=self.desktop_system_only)

    def _notify_failure(self) -> None:
        if self.on_failure is None:
            return
        try:
            self.on_failure()
        except Exception:  # noqa: BLE001 — запасная блокировка не должна скрывать ошибку
            pass  # nosec B110 — ошибка запасного пути уже логируется службой

    def run(self, username: str, verifier: Verifier,
            attempt: int = 1, max_attempts: int = 3) -> DesktopScreenResult:
        original = current_input_desktop_name()
        if not original:
            raise DesktopError("не определён исходный рабочий стол")
        hdesk = self._ensure_desktop()
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(self.timeout_s)
        port = server.getsockname()[1]
        token = secrets.token_urlsafe(24)
        cmd = screen_command(self.python, port, token, username, attempt,
                             max_attempts, self.injection_guard)
        pid = 0
        extra_pid = 0
        auto = AutoReturn(original, self.timeout_s + 5.0)
        stop = threading.Event()
        watchdog: Optional[DesktopWatchdog] = None
        switch_hook: Optional[DesktopSwitchHook] = None
        conn = None
        stream = None
        last: Optional[ScreenDecision] = None
        started = time.monotonic()
        try:
            from .desktop import current_session_id
            sid = self.session_id or current_session_id()
            pid = launch_process(cmd, self.desktop, cwd=str(ROOT),
                                 system=self.system, session_id=sid)
            if self.extra_command:
                extra_pid = launch_process(self.extra_command, self.desktop,
                                           cwd=str(ROOT), system=self.system,
                                           session_id=sid)
                _log(f"extra pid {extra_pid}")
            switch_to_desktop(self.desktop)
            time.sleep(0.5)  # дать сеансу переключиться до запуска сторожа
            _log(f"desktop after switch: {current_input_desktop_name()}")
            watchdog = DesktopWatchdog(
                self.desktop, stop, on_leave=self.on_desktop_left,
                on_timeout=self.on_desktop_timeout,
                left_timeout_s=self.desktop_left_timeout_s)
            watchdog.start()
            switch_hook = DesktopSwitchHook()
            switch_hook.start()
            conn, addr = server.accept()
            _log(f"accepted {addr}")
            conn.settimeout(self.timeout_s)
            stream = conn.makefile("rwb", buffering=0)
            received = stream.readline(256).decode("utf-8", "replace").strip()
            _log(f"token received {received[:8]} expected {token[:8]}")
            if not hmac.compare_digest(received, token):
                raise DesktopError("неверный токен канала экрана")
            write_message(stream, ScreenRequest(username, attempt, max_attempts))
            _log("request sent")
            while True:
                message = read_message(stream)
                _log("response received")
                if not isinstance(message, ScreenResponse):
                    raise ProtocolError("ожидался ответ экрана")
                last = verifier(message)
                if not isinstance(last, ScreenDecision):
                    raise ProtocolError("проверка вернула не решение")
                write_message(stream, last)
                if last.accepted:
                    return DesktopScreenResult(last, watchdog.leaves,
                                               time.monotonic() - started,
                                               watchdog.timeouts)
                # Экран сам ограничивает число попыток; если он закрылся,
                # возвращаем последнее решение.
                if not _process_alive(pid):
                    return DesktopScreenResult(last, watchdog.leaves,
                                               time.monotonic() - started,
                                               watchdog.timeouts)
        except ProtocolError as exc:
            if last is not None and "канал закрыт" in str(exc):
                return DesktopScreenResult(last, watchdog.leaves,
                                           time.monotonic() - started,
                                           watchdog.timeouts)
            self._notify_failure()
            raise DesktopError(f"сеанс экрана не завершён: {exc}") from exc
        except (socket.timeout, OSError) as exc:
            self._notify_failure()
            if isinstance(exc, DesktopError):
                raise
            raise DesktopError(f"сеанс экрана не завершён: {exc}") from exc
        finally:
            stop.set()
            if switch_hook is not None:
                switch_hook.stop()
                switch_hook.join(timeout=2)
                _log(f"desktop switches: {switch_hook.events}")
            if watchdog is not None:
                watchdog.join(timeout=2)
                _log(f"watchdog leaves: {watchdog.leaves}, failures: {watchdog.failures}, "
                     f"timeouts: {watchdog.timeouts}")
            auto.cancel()
            try:
                switch_to_desktop(original)
            except DesktopError:
                pass
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            server.close()
            if extra_pid:
                terminate_process(extra_pid)
            if pid:
                terminate_process(pid)
            close_desktop(hdesk)


def _process_alive(pid: int) -> bool:
    from .desktop import process_alive
    return process_alive(pid)
