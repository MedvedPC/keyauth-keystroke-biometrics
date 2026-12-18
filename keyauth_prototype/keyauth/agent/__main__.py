r"""Точка входа тонкого агента: ``python -m keyauth.agent``.

Агент перехватывает клавиатуру хуком WH_KEYBOARD_LL, отображает каждую
клавишу в класс (слой приватности 1) и отправляет службе кадры KeyMsg
(12 байт) по именованному каналу (keyauth.platform_.windows.pipe).

Запускается отдельно от службы — в сеансе пользователя; сам решений не
принимает, пароль и текст не видит (только класс, направление, признак
внедрения и отметку QPC).

Запуск::

    python -m keyauth.agent [--pipe \\.\pipe\keyauth-station]

Переменные окружения: KEYAUTH_PIPE (адрес канала), KEYAUTH_PIPE_KEY (ключ).
Остановка — Ctrl+C или завершение процесса.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes

from ..platform_.windows.pipe import AgentPipeClient, pipe_name
from ..platform_.windows.hook import WindowsKeyboardHook
from .thin import ThinAgent


def _message_loop() -> None:
    """Цикл сообщений потока, в котором установлен низкоуровневый хук.

    WH_KEYBOARD_LL без вызова GetMessageW в этом же потоке не доставляет
    события: хук работает только при работающем цикле сообщений.
    """
    user32 = ctypes.windll.user32
    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m keyauth.agent")
    parser.add_argument("--pipe", default=pipe_name(),
                        help="адрес именованного канала службы")
    args = parser.parse_args(argv)

    client = AgentPipeClient(address=args.pipe).connect()
    hook = WindowsKeyboardHook()
    agent = ThinAgent(hook, client.send)
    agent.start()
    try:
        _message_loop()
    except KeyboardInterrupt:
        pass
    finally:
        agent.stop()
        client.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
