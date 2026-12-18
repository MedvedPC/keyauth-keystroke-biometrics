"""Процесс-исполнитель реакции в интерактивном сеансе пользователя.

Запускается службой (сеанс 0) от SYSTEM в сеансе пользователя на рабочем
столе WinSta0\\Default: создаёт рабочий стол keyauth_verify, запускает на нём
экран проверки (DesktopScreenSession), переключает сеанс на него и связывает
экран со службой по локальному TCP-каналу (reaction_protocol): ответы экрана
(пароль и тайминги) уходят в verifier службы, решения возвращаются на экран.
Уход с рабочего стола проверки (сторож) передаётся службе событием
`desktop_left`; если пользователь остаётся вне стола проверки дольше
тайм-аута — событием `desktop_timeout` (служба завершает сеанс); по
завершении сеанса — итог `result`.

    python -m keyauth.platform_.windows.reaction_worker ^
        --connect=127.0.0.1:<port> --token=<токен> --session-id=1 --timeout=180
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import threading

from .reaction_protocol import RelayProtocolError, read_message, write_message
from .screen_protocol import ProtocolError, ScreenDecision
from .screen_session import DesktopScreenSession


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reaction_worker")
    parser.add_argument("--connect", required=True)
    parser.add_argument("--token", required=True)
    parser.add_argument("--session-id", type=int, required=True)
    parser.add_argument("--timeout", type=float, default=180.0)
    parser.add_argument("--desktop-left-timeout", type=float, default=None,
                        help="тайм-аут отсутствия на столе проверки, с (0 — без тайм-аута)")
    args = parser.parse_args(argv)

    host, _, port = args.connect.rpartition(":")
    if not host or not port.isdigit():
        print("--connect: ожидается host:port", file=sys.stderr)
        return 2
    sock = socket.create_connection((host, int(port)), timeout=15)
    stream = sock.makefile("rwb", buffering=0)
    send_lock = threading.Lock()

    def send(obj: dict) -> None:
        with send_lock:
            write_message(stream, obj)

    try:
        stream.write((args.token + "\n").encode("utf-8"))
        stream.flush()
        try:
            request = read_message(stream)
        except (EOFError, RelayProtocolError) as exc:
            return 2
        if request.get("type") != "request":
            send({"type": "result", "leaves": 0, "error": "ожидался запрос службы"})
            return 2
        username = str(request.get("username", ""))
        attempt = int(request.get("attempt", 1))
        max_attempts = int(request.get("max_attempts", 1))
        timeout_s = float(request.get("timeout_s", args.timeout))
        left_timeout = request.get("desktop_left_timeout_s",
                                   args.desktop_left_timeout)
        left_timeout_s = None if left_timeout is None else float(left_timeout)
        diag = request.get("diag") or {}
        if isinstance(diag, dict):
            for name in ("KEYAUTH_SCREEN_ERROR_LOG", "KEYAUTH_SESSION_LOG"):
                value = diag.get(name)
                if isinstance(value, str) and value:
                    os.environ[name] = value

        def verifier(resp):
            send({"type": "response", "password": resp.password,
                  "key_times": [[float(a), float(b)] for a, b in resp.key_times],
                  "defect": bool(resp.defect), "injected": bool(resp.injected)})
            try:
                message = read_message(stream)
            except (EOFError, RelayProtocolError) as exc:
                raise ProtocolError("канал решения службы закрыт") from exc
            if message.get("type") != "decision":
                raise ProtocolError("ожидалось решение службы")
            return ScreenDecision(bool(message.get("accepted")),
                                  str(message.get("message", "")))

        def on_desktop_left() -> None:
            try:
                send({"type": "event", "kind": "desktop_left"})
            except OSError:
                pass

        def on_desktop_timeout() -> None:
            try:
                send({"type": "event", "kind": "desktop_timeout"})
            except OSError:
                pass

        try:
            result = DesktopScreenSession(
                system=True, session_id=args.session_id, timeout_s=timeout_s,
                on_desktop_left=on_desktop_left,
                on_desktop_timeout=on_desktop_timeout,
                desktop_left_timeout_s=left_timeout_s).run(
                    username, verifier, attempt=attempt,
                    max_attempts=max_attempts)
            send({"type": "result", "leaves": int(result.leaves),
                  "timeouts": int(result.timeouts),
                  "elapsed_s": round(float(result.elapsed_s), 3),
                  "decision": str(result.decision)})
        except Exception as exc:  # noqa: BLE001 — ошибка должна уйти службе
            try:
                send({"type": "result", "leaves": 0,
                      "error": f"{type(exc).__name__}: {exc}"})
            except OSError:
                pass
            return 1
        return 0
    finally:
        try:
            stream.close()
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
