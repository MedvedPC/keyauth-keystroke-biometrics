"""Процесс экрана проверки (безопасный режим): запуск окна и обмен со службой.

Режимы:
- ``--demo`` — окно на текущем рабочем столе с проверкой пароля ``test-password``;
  служба не нужна, в stdout печатаются только длина пароля и число таймингов;
- без ``--demo`` — обмен JSON-строками со службой через stdin/stdout:
  служба присылает запрос, процесс возвращает пароль и тайминги, получает решение.

Отдельный рабочий стол и запуск от SYSTEM в этом режиме не используются:
это безопасная проверка окна и канала, отдельный стол — следующий шаг стенда.
"""
from __future__ import annotations

import argparse
import os
import socket
import sys
import traceback

from .hook import WindowsKeyboardHook
from .screen_app import run_demo, run_screen
from .screen_protocol import ScreenRequest, read_message


def _log(message: str) -> None:
    path = os.environ.get("KEYAUTH_SCREEN_ERROR_LOG")
    if path:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(message + "\n")
        except OSError:
            pass


def _log_error(exc: BaseException) -> None:
    _log(traceback.format_exc())


class InjectionGuard:
    """Считает программно внедрённые нажатия (LLKHF_INJECTED) в процессе экрана."""

    def __init__(self) -> None:
        self._hook = WindowsKeyboardHook()
        self.count = 0

    def start(self) -> None:
        self._hook.start(self._on_event)

    def _on_event(self, event) -> None:
        if event.is_down and event.injected:
            self.count += 1

    def __call__(self) -> bool:
        return self.count > 0

    def stop(self) -> None:
        self._hook.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Экран проверки keyauth (безопасный режим)")
    parser.add_argument("--demo", action="store_true",
                        help="демонстрация на текущем рабочем столе без службы")
    parser.add_argument("--username", default="demo", help="имя учётной записи")
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--max-attempts", type=int, default=3)
    parser.add_argument("--connect", help="host:port локального канала службы")
    parser.add_argument("--token", default="", help="одноразовый токен канала")
    parser.add_argument("--no-guard", action="store_true",
                        help="не ставить хук LLKHF_INJECTED (отладка стенда)")
    args = parser.parse_args(argv)
    _log(f"start demo={args.demo} connect={args.connect}")

    if args.demo:
        guard = InjectionGuard()
        guard.start()
        try:
            run_demo(username=args.username, injected=guard)
        finally:
            guard.stop()
        return 0

    if args.connect:
        host, _, port = args.connect.rpartition(":")
        if not host or not port.isdigit():
            print("--connect: ожидается host:port", file=sys.stderr)
            return 2
        _log(f"connecting {host}:{port}")
        sock = socket.create_connection((host, int(port)), timeout=10)
        _log("connected")
        stream = sock.makefile("rwb", buffering=0)
        if args.token:
            stream.write((args.token + "\n").encode("utf-8"))
            stream.flush()
        message = read_message(stream)
        _log("request received")
        if not isinstance(message, ScreenRequest):
            print("ожидался запрос службы", file=sys.stderr)
            return 2
        guard = InjectionGuard()
        if not args.no_guard:
            try:
                guard.start()
                _log("guard started")
            except Exception as exc:  # noqa: BLE001 — ошибка хука должна попасть в лог стенда
                _log_error(exc)
                raise
        try:
            _log("run_screen start")
            run_screen(message, stream, stream, injected=(None if args.no_guard else guard))
            _log("run_screen end")
        finally:
            guard.stop()
            stream.close()
        try:
            stream.close()
        finally:
            sock.close()
        return 0

    inp, out = sys.stdin.buffer, sys.stdout.buffer
    message = read_message(inp)
    if not isinstance(message, ScreenRequest):
        print("ожидался запрос службы", file=sys.stderr)
        return 2
    guard = InjectionGuard()
    guard.start()
    try:
        run_screen(message, inp, out, injected=guard)
    finally:
        guard.stop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    try:
        raise SystemExit(main())
    except Exception as exc:  # noqa: BLE001 — лог стенда; штатный выход не логируем
        _log_error(exc)
        raise
