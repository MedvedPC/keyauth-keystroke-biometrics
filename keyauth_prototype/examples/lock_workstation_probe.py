"""Ручная проверка LockWorkStation: отсчёт 10 с, затем блокировка.

Для разблокировки введите пароль Windows. Если передумали — «Отмена».
"""
from __future__ import annotations

from countdown import countdown
from keyauth.platform_.windows.session import WindowsSessionController


def main() -> int:
    text = ("Через 10 секунд рабочее место будет заблокировано.\n\n"
            "Разблокируйте его паролем Windows.\n"
            "Если передумали — нажмите «Отмена».")
    if not countdown(10, text, "keyauth — проверка LockWorkStation"):
        print("отменено")
        return 0
    WindowsSessionController().lock_workstation()
    print("рабочее место заблокировано")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
