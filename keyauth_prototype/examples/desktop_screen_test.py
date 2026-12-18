"""Проверка экрана на отдельном рабочем столе (без SYSTEM).

Запускать вручную на стенде. Экран переключается на `keyauth_verify`; введите
`test-password`, окно закроется и сеанс вернётся на исходный рабочий стол.
Аварийный возврат — через 65 с.
"""
from __future__ import annotations

from keyauth.platform_.windows.screen_session import DesktopScreenSession
from keyauth.platform_.windows.screen_protocol import ScreenDecision, ScreenResponse


def verifier(resp: ScreenResponse) -> ScreenDecision:
    ok = resp.password == "test-password"
    print(f"[stand] длина: {len(resp.password)}, таймингов: {len(resp.key_times)}",
          flush=True)
    return ScreenDecision(ok, "Проверка пройдена." if ok else "Неверный пароль.")


if __name__ == "__main__":
    result = DesktopScreenSession(system=False, timeout_s=60).run("demo", verifier)
    print("решение:", result.decision, "уходов с экрана:", result.leaves,
          "время, с:", round(result.elapsed_s, 1))
