"""Регистрация шаблона непрерывного режима после периода обучения.

Запускать от SYSTEM в сеансе пользователя (см. stand_launch_session.py) при
остановленной службе: скрипт читает накопленные окна периода обучения из
кэша станции, передаёт их серверу через EnrollmentClient.enroll_continuous,
сервер выпускает и подписывает шаблон непрерывного режима, станция проверяет
подпись и кладёт шаблон в кэш. После этого служба при перезапуске переходит
в режим наблюдения (непрерывный контроль).

    python C:\\keyauth\\examples\\stand_enroll_continuous.py ^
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

from keyauth.service.assembly import StationParams, build_enrollment
from keyauth.service.training import TrainingCollector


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
    parser = argparse.ArgumentParser(prog="stand_enroll_continuous", add_help=False)
    parser.add_argument("--log", default="")
    parser.add_argument("--result", default="")
    mine, _unknown = parser.parse_known_args(argv)
    params = StationParams.from_args(argv)

    log_path = mine.log or os.path.join(params.data_dir, "continuous_log.txt")
    result_path = mine.result or os.path.join(params.data_dir, "continuous_result.json")
    log = _make_log(log_path)

    def write_result(data: dict) -> None:
        try:
            with open(result_path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
        except OSError:
            pass

    try:
        client, comp = build_enrollment(params)
        policy = comp.cache.load_policy()
        if policy is None:
            raise RuntimeError("нет политики — требуется синхронизация с сервером")
        collector = TrainingCollector(comp.cache, policy, comp.config.feature,
                                      comp.outbox)
        log(f"окон обучения в кэше: {collector.collected} из "
            f"{policy.training_window_count}")
        if not collector.complete:
            raise RuntimeError(
                f"период обучения не завершён: {collector.collected} из "
                f"{policy.training_window_count} окон")
        template = client.enroll_continuous(collector)
        log(f"шаблон непрерывного режима зарегистрирован: версия {template.version}")
        sent = comp.sync.flush_outbox(comp.outbox)
        log(f"очередь аудита отправлена на сервер: событий {sent}")
        write_result({"ok": True, "mode": "continuous", "version": template.version,
                      "windows": policy.training_window_count, "audit_sent": sent})
        return 0
    except Exception as exc:  # noqa: BLE001 — причина должна попасть в журнал стенда
        log(f"ошибка регистрации непрерывного режима: {type(exc).__name__}: {exc}")
        log(traceback.format_exc())
        write_result({"ok": False, "error": f"{type(exc).__name__}: {exc}"})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
