"""Проверка SendInput полной строкой пароля на экране отдельного стола.

Запускать от SYSTEM в интерактивном сеансе пользователя (как остальные
скрипты стенда). Сеанс создаёт рабочий стол `keyauth_verify`, запускает на
нём экран проверки и процесс-атакующий (sendinput_full_worker.py), который
ждёт окно экрана и «печатает» пароль через SendInput. Verifier фиксирует,
сколько символов и таймингов дошло до экрана и поднят ли признак injected;
ожидаемый исход — полная строка доставлена, признак injected=True, отказ.

    python C:\\keyauth\\examples\\stand_sendinput_full.py ^
        --password <пароль> --session-id 1 --log C:\\keyauth\\stand\\sendinput_log.txt
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from pathlib import Path

from keyauth.platform_.windows.screen_protocol import ScreenDecision, ScreenResponse
from keyauth.platform_.windows.screen_session import DesktopScreenSession

ROOT = Path(__file__).resolve().parents[1]


def _make_log(path: str):
    def log(message: str) -> None:
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}"
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass
        try:
            if sys.stdout is not None:
                print(line, flush=True)
        except Exception:  # noqa: BLE001
            pass
    return log


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="stand_sendinput_full")
    parser.add_argument("--password", required=True)
    parser.add_argument("--session-id", type=int, default=1)
    parser.add_argument("--timeout-s", type=float, default=240.0)
    parser.add_argument("--log", default=r"C:\keyauth\stand\sendinput_full_log.txt")
    parser.add_argument("--result", default=r"C:\keyauth\stand\sendinput_full_result.json")
    args = parser.parse_args(argv)

    log = _make_log(args.log)
    worker_log = args.log + ".worker"
    pyw = Path(sys.executable).with_name("pythonw.exe")
    worker = [str(pyw if pyw.exists() else Path(sys.executable)),
              str(ROOT / "examples" / "sendinput_full_worker.py"),
              "--password", args.password, "--log", worker_log]
    got: dict = {}

    def verifier(resp: ScreenResponse) -> ScreenDecision:
        got.update(symbols=len(resp.password), timings=len(resp.key_times),
                   injected=bool(resp.injected))
        log(f"ответ экрана: символов {len(resp.password)}, "
            f"таймингов {len(resp.key_times)}, injected={resp.injected}")
        if resp.injected:
            return ScreenDecision(False, "Обнаружен программный ввод.")
        return ScreenDecision(True, "Проверка пройдена.")

    try:
        log("старт: экран на отдельном столе + SendInput полной строкой")
        result = DesktopScreenSession(
            system=True, session_id=args.session_id, timeout_s=args.timeout_s,
            extra_command=worker).run("vboxuser", verifier, attempt=1, max_attempts=1)
        log(f"сеанс завершён: решение={result.decision}, уходов={result.leaves}, "
            f"время={result.elapsed_s:.1f} с")
        worker_text = ""
        try:
            with open(worker_log, "r", encoding="utf-8") as fh:
                worker_text = fh.read()
        except OSError:
            pass
        log("журнал атакующего: " + worker_text.replace("\n", " | "))
        accept = bool(result.decision and result.decision.accepted)
        with open(args.result, "w", encoding="utf-8") as fh:
            json.dump({"ok": True, "accepted": accept, "decision": str(result.decision),
                       "leaves": result.leaves,
                       "elapsed_s": round(result.elapsed_s, 2), **got},
                      fh, ensure_ascii=False, indent=2)
        return 0
    except Exception as exc:  # noqa: BLE001
        log(f"ошибка: {type(exc).__name__}: {exc}")
        log(traceback.format_exc())
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
