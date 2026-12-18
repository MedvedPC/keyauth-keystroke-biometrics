"""Командная строка экспериментатора: `python -m keycollect.lab <команда>`.

Команды: init, new-participant, consent-received, import, status, verify,
export-keyauth, export-keyrecs, check-export, delete-participant, purge.
Пароль связки ключей — переменная окружения KEYCOLLECT_LAB_PASSPHRASE или
ввод при запуске. Вывод — только идентификаторы и агрегаты, без содержимого.
"""
from __future__ import annotations

import argparse
import getpass
import glob
import json
import os
import sys
from pathlib import Path

from ..crypto import IntegrityError
from .config import LabConfig
from .keys import create_keyring, load_keyring
from .registry import ImportRefused, LabStore

ENV_PASS = "KEYCOLLECT_LAB_PASSPHRASE"  # nosec B105 — имя переменной окружения, не пароль


def _passphrase(confirm: bool = False) -> str:
    env = os.environ.get(ENV_PASS)
    if env:
        return env
    first = getpass.getpass("Пароль связки ключей: ")
    if confirm and getpass.getpass("Повторите пароль: ") != first:
        raise ValueError("пароли не совпадают")
    return first


def _out(line: str) -> None:
    sys.stdout.write(line + "\n")


def _open(args, cfg: LabConfig) -> LabStore:
    keys = load_keyring(Path(args.lab_dir) / "keyring.json", _passphrase())
    return LabStore(args.lab_dir, keys, cfg)


def cmd_init(args, cfg: LabConfig) -> int:
    lab = Path(args.lab_dir)
    lab.mkdir(parents=True, exist_ok=True)
    keys = create_keyring(lab / "keyring.json", _passphrase(confirm=True),
                          cfg.scrypt_n, cfg.scrypt_r, cfg.scrypt_p)
    sample = {"lab_public_key": keys.public_b64, "retention_until": cfg.retention_until}
    (lab / "participant_config.json").write_text(json.dumps(sample, indent=2), encoding="utf-8")
    _out(f"Связка ключей создана, идентификатор ключа {keys.key_id}")
    _out("Открытый ключ для конфигурации участника: " + keys.public_b64)
    _out("Шаблон конфигурации участника: participant_config.json")
    return 0


def cmd_new(args, cfg: LabConfig) -> int:
    store = _open(args, cfg)
    for _ in range(args.count):
        _out(store.new_participant())
    return 0


def cmd_consent(args, cfg: LabConfig) -> int:
    pid = _open(args, cfg).mark_consent(args.participant)
    _out(f"{pid}: получение бланка согласия отмечено")
    return 0


def cmd_import(args, cfg: LabConfig) -> int:
    store = _open(args, cfg)
    rc = 0
    files: list[str] = []
    for pattern in args.files:
        if any(ch in pattern for ch in "*?["):          # маску расширяет сама программа
            matches = [m for m in sorted(glob.glob(pattern)) if Path(m).is_file()]
            if not matches:
                _out(f"{pattern}: файлы не найдены")
                rc = 1
                continue
            files.extend(matches)
        else:
            files.append(pattern)
    for f in files:
        name = Path(f).name
        try:
            r = store.import_package(f)
        except (IntegrityError, ImportRefused, OSError, ValueError) as exc:
            _out(f"{name}: ОТКЛОНЁН — {exc}")
            store.log_action("import", result="refused")
            rc = 1
            continue
        if r.kind == "deletion":
            _out(f"{name}: запрос на удаление {r.participant}, удалено: {', '.join(r.deleted) or 'нечего'}")
        else:
            _out(f"{name}: {r.participant} сессия {r.session}: импортировано "
                 f"{', '.join(r.imported) or '-'}; пропущено {', '.join(r.skipped) or '-'}")
    return rc


def cmd_status(args, cfg: LabConfig) -> int:
    store = _open(args, cfg)
    for pid, p in sorted(store.registry["participants"].items()):
        state = "ОТОЗВАНО" if p["withdrawn"] else ("бланк есть" if p["consent_paper"] else "нет бланка")
        tasks = ", ".join(f"{k}{'' if v['complete'] else '(прервано)'}"
                          for k, v in sorted(p["tasks"].items())) or "-"
        versions = ", ".join(f"{k}:{v}" for k, v in
                             sorted(p.get("app_versions", {}).items())) or "-"
        _out(f"{pid}: {state}; клавиатура: {p['keyboard'] or '-'}; "
             f"версии: {versions}; задания: {tasks}")
    return 0


def cmd_verify(args, cfg: LabConfig) -> int:
    problems = _open(args, cfg).verify()
    for pr in problems:
        _out("НАРУШЕНА ЦЕЛОСТНОСТЬ: " + pr)
    _out("Проверка завершена: " + ("ошибок нет" if not problems else f"проблем: {len(problems)}"))
    return 1 if problems else 0


def cmd_export_keyauth(args, cfg: LabConfig) -> int:
    from .export_keyauth import export_keyauth
    store = _open(args, cfg)
    keep = cfg.keep_autorepeat and not args.drop_autorepeat
    n = export_keyauth(store, args.out, keep, cfg.resume_gap_s)
    store.log_action("export_keyauth", result=f"tasks={n}")
    _out(f"Экспорт (а): заданий {n}, каталог {args.out}")
    return 0


def cmd_export_keyrecs(args, cfg: LabConfig) -> int:
    from .export_keyrecs import export_keyrecs
    store = _open(args, cfg)
    s = export_keyrecs(store, args.out, cfg.max_hold_ms, cfg.resume_gap_s, args.plaintext)
    store.log_action("export_keyrecs", result="plaintext" if args.plaintext else "encrypted")
    _out(f"Экспорт (б): заданий {s['tasks']}, строк {s['rows']}, "
         f"отпусканий без нажатия {s['orphan_releases']}; файл {args.out}")
    return 0


def cmd_check(args, cfg: LabConfig) -> int:
    from .check import check_store
    store = _open(args, cfg)
    _out("участник;сессия;задание;нажатий;из них автоповтор;автоповтор;потер.отпуск.;"
         "отпуск.без нажатия;OTHER;окон;признаков/окно")
    for c in check_store(store, cfg.keep_autorepeat, cfg.resume_gap_s):
        _out(f"{c.participant};{c.session};{c.task};{c.presses};{c.repeats};"
             f"{c.autorepeat_share:.4f};{c.lost_release_share:.4f};"
             f"{c.orphan_release_share:.4f};{c.other_share:.4f};"
             f"{c.windows};{c.features_per_window:.1f}")
    return 0


def cmd_delete(args, cfg: LabConfig) -> int:
    n = _open(args, cfg).delete_participant(args.participant)
    _out(f"{args.participant}: удалено заданий {n}")
    return 0


def cmd_purge(args, cfg: LabConfig) -> int:
    _open(args, cfg).purge(force=args.force)
    _out("Данные исследования удалены")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="keycollect.lab", description="Инструменты экспериментатора")
    p.add_argument("--lab-dir", required=True, help="каталог данных экспериментатора")
    p.add_argument("--config", help="lab_config.json (необязательно)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="создать ключи").set_defaults(fn=cmd_init)
    s = sub.add_parser("new-participant", help="выдать код участника")
    s.add_argument("--count", type=int, default=1, choices=range(1, 21), metavar="1..20")
    s.set_defaults(fn=cmd_new)
    s = sub.add_parser("consent-received", help="отметить получение бланка согласия")
    s.add_argument("participant")
    s.set_defaults(fn=cmd_consent)
    s = sub.add_parser("import", help="импортировать пакеты .kcpkg")
    s.add_argument("files", nargs="+")
    s.set_defaults(fn=cmd_import)
    sub.add_parser("status", help="состояние участников").set_defaults(fn=cmd_status)
    sub.add_parser("verify", help="проверить целостность данных").set_defaults(fn=cmd_verify)
    s = sub.add_parser("export-keyauth", help="экспорт (а) для keyauth")
    s.add_argument("--out", required=True)
    s.add_argument("--drop-autorepeat", action="store_true")
    s.set_defaults(fn=cmd_export_keyauth)
    s = sub.add_parser("export-keyrecs", help="экспорт (б) с кодами клавиш")
    s.add_argument("--out", required=True)
    s.add_argument("--plaintext", action="store_true", help="записать без шифрования")
    s.set_defaults(fn=cmd_export_keyrecs)
    sub.add_parser("check-export", help="проверка экспорта (а) модулем признаков keyauth"
                   ).set_defaults(fn=cmd_check)
    s = sub.add_parser("delete-participant", help="удалить данные участника")
    s.add_argument("participant")
    s.set_defaults(fn=cmd_delete)
    s = sub.add_parser("purge", help="удалить все данные после срока хранения")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_purge)
    return p


def main(argv: list[str] | None = None) -> int:
    """Точка входа командной строки экспериментатора."""
    args = build_parser().parse_args(argv)
    try:
        cfg = LabConfig.from_file(args.config)
        return args.fn(args, cfg)
    except (IntegrityError, ImportRefused, OSError, ValueError, KeyError) as exc:
        _out(f"Ошибка: {exc}")
        return 2
