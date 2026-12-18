"""Клиент службы для процесса экрана проверки (безопасный режим).

Запускает процесс экрана, присылает запрос, получает ответ с паролем и
таймингами, вызывает проверку службы и возвращает решение. Пароль не
журналируется; при тайм-ауте процесс завершается.
"""
from __future__ import annotations

import subprocess  # nosec B404 — запуск фиксированного модуля экрана, без shell
import sys
import threading
from pathlib import Path
from typing import Callable, Optional

from .screen_protocol import (
    ProtocolError,
    ScreenDecision,
    ScreenRequest,
    ScreenResponse,
    read_message,
    write_message,
)

Verifier = Callable[[ScreenResponse], ScreenDecision]


class ScreenProcessError(RuntimeError):
    """Процесс экрана завершился или канал нарушен."""


class ScreenProcessClient:
    def __init__(self, command: list[str], cwd: Optional[str | Path] = None,
                 timeout_s: float = 120.0) -> None:
        self._timeout_s = timeout_s
        self._proc = subprocess.Popen(  # nosec B603 — список аргументов, shell=False
            command, cwd=str(cwd) if cwd else None,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self._timer = threading.Timer(timeout_s, self._kill)
        self._timer.daemon = True
        self._timer.start()

    @classmethod
    def default(cls, timeout_s: float = 120.0) -> "ScreenProcessClient":
        return cls([sys.executable, "-m", "keyauth.platform_.windows.screen_process"],
                   timeout_s=timeout_s)

    def _kill(self) -> None:
        try:
            self._proc.kill()
        except OSError:
            pass

    def verify(self, request: ScreenRequest, verifier: Verifier) -> ScreenDecision:
        """Проводит один сеанс экрана; возвращает последнее решение."""
        if self._proc.stdin is None or self._proc.stdout is None:
            raise ScreenProcessError("канал экрана не открыт")
        write_message(self._proc.stdin, request)
        last_decision: Optional[ScreenDecision] = None
        while True:
            try:
                message = read_message(self._proc.stdout)
            except ProtocolError as exc:
                if last_decision is not None and self._proc.poll() is not None:
                    return last_decision
                code = self._proc.poll()
                err = b""
                if self._proc.stderr is not None and code is not None:
                    try:
                        err = self._proc.stderr.read(4096)
                    except OSError:
                        err = b""
                raise ScreenProcessError(
                    f"экран не ответил: {exc}; код {code}; {err.decode('utf-8', 'replace')[:300]}"
                ) from exc
            if not isinstance(message, ScreenResponse):
                raise ScreenProcessError("ожидался ответ экрана")
            decision = verifier(message)
            if not isinstance(decision, ScreenDecision):
                raise ScreenProcessError("проверка вернула не решение")
            last_decision = decision
            try:
                write_message(self._proc.stdin, decision)
            except (BrokenPipeError, OSError) as exc:
                if self._proc.poll() is not None:
                    return decision
                raise ScreenProcessError("канал экрана закрылся") from exc
            if decision.accepted:
                return decision
            # Экран сам ограничивает число попыток; ждём следующий ответ
            # или завершение процесса.
            if self._proc.poll() is not None:
                return decision

    def close(self) -> None:
        self._timer.cancel()
        try:
            self._proc.terminate()
            self._proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            self._kill()

    def __enter__(self) -> "ScreenProcessClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
