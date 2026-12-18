"""Уровень 1: SendInput в demo-экран на текущем рабочем столе.

Окно demo-экрана открывается на текущем столе (без переключения). Отдельный
процесс-атакующий находит его, ставит в фокус и отправляет `test-password`
через SendInput. Экран должен увидеть LLKHF_INJECTED и отклонить ввод.
Пользователь ничего не вводит.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG = Path(__file__).with_name("demo_sendinput.log")
WORKER = Path(__file__).with_name("sendinput_worker.py")


def main() -> int:
    pyw = Path(sys.executable).with_name("pythonw.exe")
    pyw = pyw if pyw.exists() else Path(sys.executable)
    log = open(LOG, "w", encoding="utf-8")
    env = os.environ.copy()
    env["KEYAUTH_SCREEN_ERROR_LOG"] = str(Path(__file__).with_name("demo_screen_error.log"))
    env["KEYAUTH_WORKER_LOG"] = str(Path(__file__).with_name("demo_worker.log"))
    demo = subprocess.Popen(
        [str(pyw), "-m", "keyauth.platform_.windows.screen_process",
         "--demo", "--username", "demo"],
        cwd=str(ROOT), env=env, stdout=log, stderr=subprocess.STDOUT,
        creationflags=0x08000000,  # CREATE_NO_WINDOW
    )
    try:
        time.sleep(2.5)
        worker = subprocess.run(
            [str(pyw), str(WORKER)], cwd=str(ROOT), env=env,
            creationflags=0x08000000, timeout=20,
        )
        print("worker exit", worker.returncode)
        for _ in range(20):
            if demo.poll() is not None:
                break
            time.sleep(0.25)
        print("demo exit", demo.poll())
    finally:
        if demo.poll() is None:
            demo.terminate()
        log.close()
    print("=== demo log ===")
    print(LOG.read_text(encoding="utf-8"))
    wl = Path(__file__).with_name("demo_worker.log")
    if wl.exists():
        print("=== worker log ===")
        print(wl.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
