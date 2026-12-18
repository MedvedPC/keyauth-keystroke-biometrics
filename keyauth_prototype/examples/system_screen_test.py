"""Проверка экрана от SYSTEM на отдельном рабочем столе.

Запускать **от имени администратора**. Скрипт:
- проверяет права;
- создаёт `keyauth_verify` с DACL только для SYSTEM;
- запускает экран от SYSTEM в текущем сеансе пользователя;
- переключает сеанс, принимает `test-password`, возвращает исходный стол.

Без прав администратора скрипт завершается с кодом 2 и ничего не переключает.
"""
from __future__ import annotations

import ctypes
import sys
import traceback
from pathlib import Path

from keyauth.platform_.windows.screen_protocol import ScreenDecision, ScreenResponse
from keyauth.platform_.windows.screen_session import DesktopScreenSession


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def verifier(resp: ScreenResponse) -> ScreenDecision:
    ok = resp.password == "test-password"
    print(f"[system] длина: {len(resp.password)}, таймингов: {len(resp.key_times)}",
          flush=True)
    return ScreenDecision(ok, "Проверка пройдена." if ok else "Неверный пароль.")


RESULT = Path(__file__).with_name("system_screen_result.txt")


def main() -> int:
    if not is_admin():
        text = "admin: no\nНужны права администратора."
        RESULT.write_text(text + "\n", encoding="utf-8")
        print(text)
        return 2
    try:
        result = DesktopScreenSession(system=True, timeout_s=60,
                             desktop_system_only=False).run("demo", verifier)
        text = (f"admin: yes\ndecision: {result.decision}\n"
                f"leaves: {result.leaves}\ntime_s: {result.elapsed_s:.1f}\n")
        RESULT.write_text(text, encoding="utf-8")
        print(text)
        return 0
    except Exception as exc:  # noqa: BLE001 — результат нужен для протокола
        text = "admin: yes\nerror: " + repr(exc) + "\n" + traceback.format_exc()
        RESULT.write_text(text, encoding="utf-8")
        print(text)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
