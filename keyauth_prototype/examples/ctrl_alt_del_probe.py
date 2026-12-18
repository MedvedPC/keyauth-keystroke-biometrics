"""Ручная проверка Ctrl+Alt+Del на экране отдельного рабочего стола.

Показывает отсчёт 10 с (можно отменить), затем переключает на `keyauth_verify`
и держит экран до 45 с. Нажмите Ctrl+Alt+Del, когда появится окно; для выхода
с защищённого стола нажмите Esc. Ввод пароля не требуется.
"""
from __future__ import annotations

import os
from pathlib import Path

from countdown import countdown
from keyauth.platform_.windows.screen_protocol import ScreenDecision, ScreenResponse
from keyauth.platform_.windows.screen_session import DesktopScreenSession

LOG = Path(__file__).with_name("ctrl_alt_del.log")


def verifier(resp: ScreenResponse) -> ScreenDecision:
    print(f"[ctrl-alt-del] ввод не требуется; получено {len(resp.password)} символов",
          flush=True)
    return ScreenDecision(False, "Тест Ctrl+Alt+Del: ввод не требуется.")


def main() -> int:
    text = ("Через 10 секунд экран переключится на keyauth_verify.\n\n"
            "Когда появится окно проверки, нажмите Ctrl+Alt+Del.\n"
            "Для выхода с защищённого стола нажмите Esc.\n"
            "Пароль вводить не нужно.\n\n"
            "Если передумали — нажмите «Отмена».")
    if not countdown(10, text, "keyauth — проверка Ctrl+Alt+Del"):
        print("отменено")
        return 0
    LOG.unlink(missing_ok=True)
    os.environ["KEYAUTH_SESSION_LOG"] = str(LOG)
    try:
        DesktopScreenSession(timeout_s=45).run("demo", verifier)
    except Exception as exc:  # noqa: BLE001 — результат стенда
        print("сеанс завершён:", type(exc).__name__, exc)
    if LOG.exists():
        print("=== watchdog ===")
        print(LOG.read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
