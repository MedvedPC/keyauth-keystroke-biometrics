"""Запуск тонкого агента (`python -m keyauth.agent`) в сеансе пользователя.

Агент работает от SYSTEM в интерактивном сеансе пользователя: служба
(LocalSystem) создаёт именованный канал `\\\\.\\pipe\\keyauth-station`,
агент подключается к нему с общим ключом (authkey). Запуск того же агента от
vboxuser может не пройти по ACL канала, поэтому агент поднимается токеном
SYSTEM интерактивного сеанса (winlogon.exe) на рабочем столе сеанса, подобно
скриптам стенда.

Служебный скрипт запускается от SYSTEM (через schtasks) и лишь передаёт
запуск в сеанс пользователя. PID агента пишется в файл результата.

    python C:\\keyauth\\examples\\stand_agent_start.py --result C:\\keyauth\\stand\\agent_pid.txt
"""
from __future__ import annotations

import argparse
import sys
import time


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stand_agent_start")
    parser.add_argument("--session-id", type=int, default=0,
                        help="сеанс пользователя; 0 — найти активный сеанс")
    parser.add_argument("--desktop", default=r"WinSta0\Default")
    parser.add_argument("--root", default=r"C:\keyauth")
    parser.add_argument("--result", default=r"C:\keyauth\stand\agent_pid.txt")
    args = parser.parse_args(argv)

    from keyauth.platform_.windows.desktop import launch_process
    from keyauth.platform_.windows.session import find_user_session

    session_id = args.session_id
    if session_id <= 0:
        found = find_user_session()
        if found is None:
            print("активный сеанс пользователя не найден", file=sys.stderr)
            return 2
        session_id = found[0]

    pid = launch_process([sys.executable, "-m", "keyauth.agent"],
                         args.desktop, cwd=args.root, system=True,
                         session_id=session_id)
    try:
        with open(args.result, "w", encoding="utf-8") as fh:
            fh.write(f"{pid} {session_id} {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
    except OSError:
        pass
    try:
        print(f"агент запущен в сеансе {session_id}, pid {pid}", flush=True)
    except Exception:  # noqa: BLE001 — консоль может не знать UTF-8
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
