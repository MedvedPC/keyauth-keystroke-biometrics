"""Показ экрана проверки в интерактивном сеансе пользователя из службы.

Служба работает в сеансе 0, а рабочие столы и переключение рабочего стола
принадлежат сеансу пользователя. Поэтому экран проверки на отдельном рабочем
столе запускается процессом-исполнителем (reaction_worker) в сеансе
пользователя от SYSTEM (токен winlogon), а служба обменивается с ним по
локальному TCP-каналу (127.0.0.1, случайный порт, одноразовый токен):
ответы экрана (пароль и тайминги) передаются в verifier службы, решения
возвращаются на экран.

Если исполнитель не подключился, канал нарушен или экран не вернул решение,
RelayResult.decision = None — Reactor переходит к запасному пути.
"""
from __future__ import annotations

import hmac
import secrets
import socket
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .desktop import DesktopError, launch_process, terminate_process
from .reaction_protocol import RelayProtocolError, read_message, write_message
from .screen_protocol import ScreenDecision, ScreenResponse

ROOT = Path(__file__).resolve().parents[3]
WORKER_TIMEOUT_S = 180.0
CONNECT_TIMEOUT_S = 60.0


@dataclass
class RelayResult:
    decision: Optional[ScreenDecision]
    leaves: int = 0
    elapsed_s: float = 0.0
    error: str = ""


def worker_command(python: str, port: int, token: str, session_id: int,
                   timeout_s: float) -> list[str]:
    """Команда процесса-исполнителя (значения передаются через '=')."""
    return [python, "-m", "keyauth.platform_.windows.reaction_worker",
            f"--connect=127.0.0.1:{port}", f"--token={token}",
            f"--session-id={session_id}", f"--timeout={timeout_s}"]


def _worker_python() -> str:
    candidate = Path(sys.executable).with_name("pythonw.exe")
    return str(candidate) if candidate.exists() else sys.executable


class UserSessionScreenRelay:
    def __init__(self, session_id: int, verifier: Callable[[ScreenResponse], ScreenDecision],
                 *, timeout_s: float = WORKER_TIMEOUT_S,
                 on_event: Optional[Callable[[str], None]] = None,
                 python: Optional[str] = None,
                 connect_timeout_s: float = CONNECT_TIMEOUT_S,
                 diag: Optional[dict[str, str]] = None,
                 desktop_left_timeout_s: Optional[float] = None,
                 launcher: Optional[Callable[[list[str], str, str, int], int]] = None) -> None:
        self.session_id = int(session_id)
        self._verifier = verifier
        self._timeout_s = float(timeout_s)
        self._on_event = on_event
        self._python = python or _worker_python()
        self._connect_timeout_s = float(connect_timeout_s)
        self._diag = dict(diag or {})
        self._desktop_left_timeout_s = (None if desktop_left_timeout_s is None
                                        else float(desktop_left_timeout_s))
        self._launcher = launcher

    def _launch(self, command: list[str]) -> int:
        if self._launcher is not None:
            return self._launcher(command, r"WinSta0\Default", str(ROOT), self.session_id)
        return launch_process(command, r"WinSta0\Default", cwd=str(ROOT),
                              system=True, session_id=self.session_id)

    def run(self, username: str, attempt: int = 1,
            max_attempts: int = 1) -> RelayResult:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(self._connect_timeout_s)
        port = server.getsockname()[1]
        token = secrets.token_urlsafe(24)
        command = worker_command(self._python, port, token, self.session_id,
                                 self._timeout_s)
        pid = 0
        conn = None
        stream = None
        last: Optional[ScreenDecision] = None
        leaves = 0
        worker_error = ""
        started = time.monotonic()
        try:
            pid = self._launch(command)
            try:
                conn, _addr = server.accept()
            except (socket.timeout, OSError) as exc:
                raise DesktopError("процесс реакции не подключился к каналу") from exc
            conn.settimeout(self._timeout_s + 120.0)
            stream = conn.makefile("rwb", buffering=0)
            received = stream.readline(256).decode("utf-8", "replace").strip()
            if not hmac.compare_digest(received, token):
                raise DesktopError("неверный токен канала реакции")
            write_message(stream, {"type": "request", "username": username,
                                   "attempt": int(attempt),
                                   "max_attempts": int(max_attempts),
                                   "timeout_s": self._timeout_s,
                                   "desktop_left_timeout_s": self._desktop_left_timeout_s,
                                   "diag": self._diag})
            while True:
                try:
                    message = read_message(stream)
                except (EOFError, RelayProtocolError, OSError) as exc:
                    if not worker_error:
                        if isinstance(exc, (socket.timeout, TimeoutError)):
                            worker_error = "тайм-аут ожидания ответа экрана"
                        elif isinstance(exc, EOFError):
                            worker_error = "канал реакции закрыт без результата"
                        else:
                            worker_error = str(exc)
                    break
                kind = message.get("type")
                if kind == "response":
                    try:
                        resp = ScreenResponse(
                            password=str(message.get("password", "")),
                            key_times=[[float(a), float(b)] for a, b in
                                       message.get("key_times", [])],
                            defect=bool(message.get("defect", False)),
                            injected=bool(message.get("injected", False)))
                        resp.validate()
                    except Exception as exc:  # noqa: BLE001 — канал не должен пропускать мусор
                        worker_error = f"некорректный ответ экрана: {exc}"
                        break
                    decision = self._verifier(resp)
                    if not isinstance(decision, ScreenDecision):
                        worker_error = "verifier вернул не решение"
                        break
                    last = decision
                    write_message(stream, {"type": "decision",
                                           "accepted": bool(decision.accepted),
                                           "message": decision.message})
                elif kind == "event":
                    event_kind = message.get("kind")
                    if (event_kind in ("desktop_left", "desktop_timeout")
                            and self._on_event is not None):
                        try:
                            self._on_event(event_kind)
                        except Exception:  # noqa: BLE001 — обработчик не ломает канал
                            pass
                elif kind == "result":
                    leaves = int(message.get("leaves", 0) or 0)
                    worker_error = str(message.get("error", "") or "")
                    break
                else:
                    worker_error = f"неизвестное сообщение канала реакции: {kind!r}"
                    break
        finally:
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
            if pid:
                terminate_process(pid)
        return RelayResult(last, leaves, time.monotonic() - started, worker_error)
