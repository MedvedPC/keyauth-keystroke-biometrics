"""Регистрация шаблона входа на стенде через реальный экран проверки.

Запускать от SYSTEM в интерактивном сеансе пользователя (см.
stand_launch_session.py): скрипт строит зависимости станции (кэш, транспорт,
очередь аудита), n_reference_samples раз открывает экран проверки на отдельном
рабочем столе `keyauth_verify` и запоминает тайминги эталонных вводов пароля.
Решение на экране всегда «принято» — экран закрывается, а тайминги копятся в
замыкании verifier. Набранные эталоны передаются в EnrollmentClient: служба
считает позиционные векторы признаков, сервер выпускает и подписывает шаблон,
станция проверяет подпись и кладёт шаблон в кэш.

Пароль экрана не журналируется: в журнал пишутся только длина строки и число
пар нажатие–отпускание.

Запуск (после остановки службы: общий кэш и очередь аудита не должны
пересекаться по записи):

    python C:\\keyauth\\examples\\stand_enroll_login.py ^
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

from keyauth.features import fixed_text
from keyauth.platform_.windows.screen_protocol import ScreenDecision, ScreenResponse
from keyauth.platform_.windows.screen_session import DesktopScreenSession
from keyauth.service.assembly import StationParams, build_enrollment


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
    parser = argparse.ArgumentParser(prog="stand_enroll_login", add_help=False)
    parser.add_argument("--log", default="")
    parser.add_argument("--result", default="")
    parser.add_argument("--session-id", type=int, default=1)
    parser.add_argument("--timeout-s", type=float, default=180.0)
    mine, _unknown = parser.parse_known_args(argv)
    params = StationParams.from_args(argv)

    log_path = mine.log or os.path.join(params.data_dir, "enroll_log.txt")
    result_path = mine.result or os.path.join(params.data_dir, "enroll_result.json")
    log = _make_log(log_path)
    log(f"регистрация шаблона входа: sid={params.user_sid} станция={params.station_id}")

    def write_result(data: dict) -> None:
        try:
            with open(result_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass

    try:
        client, comp = build_enrollment(params)
        log("зависимости собраны (кэш DPAPI, TLS-транспорт, очередь аудита)")
        startup = comp.sync.startup()
        log(f"режим до регистрации: {startup.mode.value} ({startup.reason or '-'})")
        policy = comp.cache.load_policy()
        if policy is None:
            raise RuntimeError("нет политики — требуется доступность сервера")
        need = policy.n_reference_samples
        log(f"эталонных вводов требуется: {need}")

        accepted: list[list[tuple[float, float]]] = []

        def verifier(resp: ScreenResponse) -> ScreenDecision:
            if resp.injected:
                log("ввод отклонён: обнаружен программный ввод")
                return ScreenDecision(False, "Обнаружен программный ввод.")
            if resp.defect:
                log("ввод отклонён: помечен как дефектный")
                return ScreenDecision(False, "Повторите ввод.")
            key_times = [(float(a), float(b)) for a, b in resp.key_times]
            vec = fixed_text.extract_repetition(key_times, comp.config.feature)
            if vec is None:
                log(f"ввод отклонён: дефектный эталон, таймингов {len(key_times)}")
                return ScreenDecision(False, "Повторите ввод.")
            accepted.append(key_times)
            holds = [(u - d) * 1000.0 for d, u in key_times]
            dds = [(key_times[i + 1][0] - key_times[i][0]) * 1000.0
                   for i in range(len(key_times) - 1)]
            log(f"принят эталон {len(accepted)}/{need}: "
                f"символов {len(resp.password)}, таймингов {len(key_times)}; "
                f"удержание {sum(holds) / len(holds):.1f} мс "
                f"(мин {min(holds):.1f}, макс {max(holds):.1f}), "
                f"интервал {sum(dds) / len(dds):.1f} мс")
            return ScreenDecision(True, "Эталон принят.")

        username = params.username or "vboxuser"
        runs = 0
        while len(accepted) < need and runs < need * 2:
            runs += 1
            log(f"сеанс экрана {runs}: ожидание ввода ({len(accepted)}/{need})")
            result = DesktopScreenSession(
                system=True, session_id=mine.session_id,
                timeout_s=mine.timeout_s).run(
                    username, verifier, attempt=1, max_attempts=1)
            log(f"сеанс {runs} завершён: решение={result.decision}, "
                f"уходов с экрана={result.leaves}, время={result.elapsed_s:.1f} с")
        if len(accepted) < need:
            raise RuntimeError(f"набрано эталонов {len(accepted)} из {need}")

        template = client.enroll_login(accepted)
        log(f"шаблон входа зарегистрирован: версия {template.version}, sid {template.user_id}")
        sent = comp.sync.flush_outbox(comp.outbox)
        log(f"очередь аудита отправлена на сервер: событий {sent}")
        write_result({"ok": True, "mode": "login", "version": template.version,
                      "samples": len(accepted), "sessions": runs,
                      "audit_sent": sent})
        return 0
    except Exception as exc:  # noqa: BLE001 — причина должна попасть в журнал стенда
        log(f"ошибка регистрации: {type(exc).__name__}: {exc}")
        log(traceback.format_exc())
        write_result({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
