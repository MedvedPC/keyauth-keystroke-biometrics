"""Проверка входа через реальный экран на стенде.

Запускать от SYSTEM в интерактивном сеансе пользователя (см.
stand_launch_session.py), при остановленной службе: общий кэш станции и
очередь аудита не должны писаться параллельно. Скрипт собирает зависимости
станции, создаёт координатор (в режиме NORMAL), открывает экран проверки на
рабочем столе `keyauth_verify`, передаёт пароль и тайминги в
StationService.submit_verification и возвращает решение экрана. Пароль не
журналируется: только длины и итоговое решение.

Запуск:

    python C:\\keyauth\\examples\\stand_login_check.py ^
        --config C:\\keyauth\\stand\\station_config.json ^
        --data-dir C:\\keyauth\\stand\\station_data ^
        --sid S-1-5-21-...-1000 --station-id WS-VM01 --username vboxuser
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback

from keyauth.platform_.windows.clock import WindowsHighResClock
from keyauth.platform_.windows.screen_protocol import ScreenDecision, ScreenResponse
from keyauth.platform_.windows.screen_session import (
    DesktopScreenSession, screen_decision)
from keyauth.platform_.windows.session import WindowsSessionController
from keyauth.service.assembly import StationParams, build_components
from keyauth.service.station import StationService
from keyauth.service.sync import StartupMode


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
        except Exception:  # noqa: BLE001 — консоль может отсутствовать или не знать UTF-8
            pass
    return log


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(prog="stand_login_check", add_help=False)
    parser.add_argument("--log", default="")
    parser.add_argument("--result", default="")
    parser.add_argument("--session-id", type=int, default=1)
    parser.add_argument("--timeout-s", type=float, default=180.0)
    mine, _unknown = parser.parse_known_args(argv)
    params = StationParams.from_args(argv)

    log_path = mine.log or os.path.join(params.data_dir, "login_log.txt")
    result_path = mine.result or os.path.join(params.data_dir, "login_result.json")
    log = _make_log(log_path)
    log(f"проверка входа через экран: sid={params.user_sid} станция={params.station_id}")

    def write_result(data: dict) -> None:
        try:
            with open(result_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass

    try:
        comp = build_components(params)
        startup = comp.sync.startup()
        log(f"режим службы: {startup.mode.value} ({startup.reason or '-'})")
        if startup.mode is not StartupMode.NORMAL:
            raise RuntimeError(f"станция не готова к проверке входа: {startup.mode.value}")
        station = StationService(
            config=comp.config, cache=comp.cache, clock=WindowsHighResClock(),
            session=WindowsSessionController(), audit=comp.outbox,
            user_id=params.user_sid, station_id=params.station_id)
        log("координатор создан: шаблон входа и политика загружены")

        username = params.username or "vboxuser"
        decisions: list[str] = []

        def verifier(resp: ScreenResponse) -> ScreenDecision:
            if resp.injected:
                log("ввод отклонён: обнаружен программный ввод")
                return ScreenDecision(False, "Обнаружен программный ввод.")
            key_times = [(float(a), float(b)) for a, b in resp.key_times]
            decision = station.submit_verification(username, resp.password, key_times)
            decisions.append(decision.value)
            screen = screen_decision(decision)
            log(f"решение службы: {decision.value}; экран: accepted={screen.accepted} "
                f"«{screen.message}»; символов {len(resp.password)}, "
                f"таймингов {len(key_times)}")
            return screen

        result = DesktopScreenSession(
            system=True, session_id=mine.session_id,
            timeout_s=mine.timeout_s).run(username, verifier, attempt=1, max_attempts=1)
        log(f"сеанс экрана завершён: решение={result.decision}, "
            f"уходов с экрана={result.leaves}, время={result.elapsed_s:.1f} с")
        station.end_session()
        sent = comp.sync.flush_outbox(comp.outbox)
        log(f"очередь аудита отправлена на сервер: событий {sent}")
        accepted = bool(result.decision and result.decision.accepted)
        write_result({"ok": accepted, "decisions": decisions,
                      "accepted": accepted, "leaves": result.leaves,
                      "elapsed_s": round(result.elapsed_s, 2), "audit_sent": sent})
        return 0 if accepted else 2
    except Exception as exc:  # noqa: BLE001 — причина должна попасть в журнал стенда
        log(f"ошибка проверки входа: {type(exc).__name__}: {exc}")
        log(traceback.format_exc())
        write_result({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
