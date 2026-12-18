"""Проверка отдельного рабочего стола: notepad на keyauth_probe и возврат.

Запускать вручную на стенде. Экран на несколько секунд переключается на
отдельный рабочий стол с Блокнотом; аварийный процесс-сторож возвращает
исходный рабочий стол через 12 с, даже если основной процесс завис.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

from keyauth.platform_.windows.desktop import (
    AutoReturn, close_desktop, create_desktop, current_input_desktop_name,
    launch_process, switch_to_desktop,
)

NAME = "keyauth_probe"
HOLD_S = 4.0


def main() -> int:
    original = current_input_desktop_name()
    if not original:
        print("не удалось определить исходный рабочий стол")
        return 2
    print("исходный рабочий стол:", original)
    # Независимый сторож: вернёт исходный стол, даже если этот процесс упадёт.
    guard = (
        "import time\n"
        "from keyauth.platform_.windows.desktop import switch_to_desktop\n"
        "time.sleep(12)\n"
        f"switch_to_desktop({original!r})\n"
    )
    subprocess.Popen([sys.executable, "-c", guard],
                     cwd=str(Path(__file__).resolve().parents[1]))
    hdesk = create_desktop(NAME, system_only=False)
    auto = AutoReturn(original, HOLD_S + 4.0)
    pid = 0
    try:
        pid = launch_process(["notepad.exe"], NAME)
        print("notepad PID", pid, "на", NAME)
        switch_to_desktop(NAME)
        print("переключились; возврат через", HOLD_S, "с")
        time.sleep(HOLD_S)
    finally:
        try:
            switch_to_desktop(original)
            print("вернулись на", original)
        finally:
            auto.cancel()
            if pid:
                subprocess.run(["taskkill", "/PID", str(pid), "/F"],
                               capture_output=True, check=False)
            close_desktop(hdesk)
    print("готово")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
