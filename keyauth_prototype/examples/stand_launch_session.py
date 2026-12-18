"""Запуск скрипта стенда от SYSTEM в интерактивном сеансе пользователя.

Обвязка стенда (регистрация шаблона, проверка входа через экран) должна
работать от SYSTEM: кэш станции и ключ в нём защищены DPAPI в контексте
LocalSystem. Но запускать её через планировщик (`schtasks /ru SYSTEM`) —
значит получить сеанс 0, где нет интерактивного рабочего стола пользователя:
рабочие столы у каждого сеанса свои, и переключение сеанса 0 пользователь не
увидит. Поэтому сеанс 0 служит только «трамплином»: этот скрипт берёт токен
SYSTEM интерактивного сеанса (winlogon.exe нужного сеанса) и запускает
целевой скрипт на рабочем столе `WinSta0\\Default` сеанса пользователя.

Запуск (от SYSTEM, например через schtasks):

    python C:\\keyauth\\examples\\stand_launch_session.py ^
        --script C:\\keyauth\\examples\\stand_enroll_login.py ^
        -- --config C:\\keyauth\\stand\\station_config.json ...

Целевой скрипт пишет свой журнал сам (stdout у процесса без консоли).
"""
from __future__ import annotations

import argparse
import os
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stand_launch_session")
    parser.add_argument("--script", help="скрипт (абсолютный путь) для запуска в сеансе")
    parser.add_argument("--program", help="вместо скрипта: программа (например, notepad.exe)")
    parser.add_argument("--session-id", type=int, default=1,
                        help="интерактивный сеанс пользователя (по умолчанию 1)")
    parser.add_argument("--desktop", default=r"WinSta0\Default",
                        help="рабочий стол сеанса (по умолчанию WinSta0\\Default)")
    parser.add_argument("script_args", nargs=argparse.REMAINDER,
                        help="аргументы целевого скрипта после --")
    args = parser.parse_args(argv)

    if not args.script and not args.program:
        parser.error("нужен --script или --program")

    extra = list(args.script_args)
    if extra and extra[0] == "--":
        extra = extra[1:]
    if args.program:
        program = args.program
        command = [program, *extra]
        cwd = os.path.dirname(program)
    else:
        script = os.path.abspath(args.script)
        command = [sys.executable, "-u", script, *extra]
        cwd = os.path.dirname(script)

    from keyauth.platform_.windows.desktop import launch_process

    pid = launch_process(command, args.desktop, cwd=cwd,
                         system=True, session_id=args.session_id)
    print(f"launched pid {pid}: {command[0]} (session {args.session_id})", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
