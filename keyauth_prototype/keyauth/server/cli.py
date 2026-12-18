"""Командная строка сервера управления: python -m keyauth.server <команда>.

Команды:
  init-keys      создать связку ключей (подпись Ed25519 + ключ данных) и вывести
                 открытый ключ для установки на станциях;
  create-admin   создать учётную запись администратора (пароль вводится);
  add-station    зарегистрировать станцию по файлу её сертификата;
  pki-ca, pki-server, pki-station   сертификаты учебного стенда;
  verify-log     проверить целостность журнала (цепочка и конец журнала);
  purge-log      выгрузить в архив и удалить записи старше срока хранения;
  anchor-log     зафиксировать конец журнала (подписанный файл в каталоге архива);
  verify-archive проверить архив журнала (подпись, номера, цепочка mac);
  reset-totp     сбросить TOTP администратора (потерян телефон);
  run-api        запустить API станций (TLS с сертификатом клиента);
  run-panel      запустить веб-панель администратора.

Пароли (связки ключей, администратора, ключа станции) в аргументах не
передаются: переменная окружения или ввод с клавиатуры без отображения.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
import sys

from .config import ServerConfig
from .keys import Keyring, passphrase_from_env


def _config(path: str) -> ServerConfig:
    return ServerConfig.from_file(path) if path else ServerConfig()


def _ask(prompt: str, confirm: bool = False) -> str:
    value = getpass.getpass(prompt)
    if confirm and getpass.getpass("Повторите: ") != value:
        raise SystemExit("пароли не совпадают")
    return value


def _passphrase(cfg: ServerConfig, confirm: bool = False) -> str:
    return passphrase_from_env(cfg.keyring_passphrase_env) or \
        _ask("Пароль связки ключей: ", confirm)


def _context(cfg: ServerConfig):
    from .context import ServerContext
    return ServerContext.open(cfg, _passphrase(cfg))


def cmd_init_keys(args) -> None:
    cfg = _config(args.config)
    keyring = Keyring.generate()
    keyring.save(cfg.keyring_path, _passphrase(cfg, confirm=True))
    pub = base64.b64encode(keyring.public_key()).decode()
    print(f"Связка ключей создана: {cfg.keyring_path}")
    print(f"Открытый ключ сервера (для станций, base64): {pub}")


def cmd_create_admin(args) -> None:
    from .panel.app import MAX_PASSWORD_LEN, USERNAME_RE
    from .panel.security import PasswordHasher
    cfg = _config(args.config)
    if not USERNAME_RE.fullmatch(args.username):
        raise SystemExit("имя: 3–64 символа, латиница, цифры, . _ -")
    ctx = _context(cfg)
    password = _ask("Пароль администратора: ", confirm=True)
    if not cfg.panel.password_min_length <= len(password) <= MAX_PASSWORD_LEN:
        raise SystemExit(f"пароль: от {cfg.panel.password_min_length} символов")
    hasher = PasswordHasher(cfg.panel.scrypt_n, cfg.panel.scrypt_r, cfg.panel.scrypt_p)
    ctx.repos.admins.add(args.username, hasher.hash(password), args.role)
    ctx.audit.append(source="server", kind="admin_added", actor=None,
                     details={"target": args.username, "role": args.role, "via": "cli"})
    print(f"Учётная запись {args.username} ({args.role}) создана")


def cmd_add_station(args) -> None:
    from .tlsident import certificate_identity
    cfg = _config(args.config)
    with open(args.cert, "r", encoding="ascii") as fh:
        pem = fh.read()
    station_id, fingerprint = certificate_identity(pem)
    ctx = _context(cfg)
    ctx.repos.stations.add(station_id, fingerprint, args.description)
    ctx.audit.append(source="server", kind="station_added", station_id=station_id,
                     details={"fingerprint": fingerprint, "via": "cli"})
    print(f"Станция {station_id} зарегистрирована, отпечаток {fingerprint}")


def cmd_pki_ca(args) -> None:
    from . import pki
    os.makedirs(args.out_dir, mode=0o700, exist_ok=True)
    ca = pki.create_ca()
    pki.write_private(os.path.join(args.out_dir, "ca.key"), ca.key_pem())
    with open(os.path.join(args.out_dir, "ca.pem"), "wb") as fh:
        fh.write(ca.cert_pem)
    print(f"CA стенда создан в {args.out_dir}")


def cmd_pki_server(args) -> None:
    from . import pki
    ca = pki.load_ca(os.path.join(args.ca_dir, "ca.pem"), os.path.join(args.ca_dir, "ca.key"))
    issued = pki.issue_server_cert(ca, args.host)
    pki.write_private(args.out_prefix + ".key", issued.key_pem())
    with open(args.out_prefix + ".pem", "wb") as fh:
        fh.write(issued.cert_pem)
    print(f"Сертификат сервера: {args.out_prefix}.pem")


def cmd_pki_station(args) -> None:
    from . import pki
    ca = pki.load_ca(os.path.join(args.ca_dir, "ca.pem"), os.path.join(args.ca_dir, "ca.key"))
    issued = pki.issue_station_cert(ca, args.station_id)
    password = _ask("Пароль ключа станции: ", confirm=True).encode("utf-8")
    pki.write_private(args.out_prefix + ".key", issued.key_pem(password))
    with open(args.out_prefix + ".pem", "wb") as fh:
        fh.write(issued.cert_pem)
    print(f"Сертификат станции {args.station_id}: {args.out_prefix}.pem")


def cmd_verify_log(args) -> None:
    ctx = _context(_config(args.config))
    status = ctx.audit.verify_chain()
    tail = ctx.retention.check_tail()
    print("цепочка цела" if status.ok else
          f"нарушение на записи {status.first_bad_seq} ({status.reason})",
          f"(проверено записей: {status.checked}, начиная с № {status.start_seq})")
    print("конец журнала:", "не фиксировался" if tail.reason == "no_anchor" else
          ("совпадает" if tail.ok else f"нарушение ({tail.reason})"))
    if not (status.ok and tail.ok):
        sys.exit(2)


def cmd_purge_log(args) -> None:
    result = _context(_config(args.config)).retention.purge()
    if result.refused:
        print("очистка отменена: нарушена целостность журнала")
        sys.exit(2)
    print(f"удалено записей: {result.purged}" +
          (f", архив {result.archive}" if result.archive else ""))


def cmd_anchor_log(args) -> None:
    print("зафиксировано:", _context(_config(args.config)).retention.anchor_head() or "журнал пуст")


def cmd_verify_archive(args) -> None:
    from .retention import verify_archive
    ctx = _context(_config(args.config))
    status = verify_archive(args.archive, ctx.keys.public_key(), ctx.keys.subkey("log-mac"))
    print("архив цел" if status.ok else f"архив повреждён ({status.reason})",
          f"(записей: {status.records}, № {status.first_seq}–{status.last_seq})")
    if not status.ok:
        sys.exit(2)


def cmd_reset_totp(args) -> None:
    ctx = _context(_config(args.config))
    if ctx.repos.admins.get(args.username) is None:
        raise SystemExit("учётная запись не найдена")
    ctx.repos.admins.reset_totp(args.username)
    ctx.repos.sessions.delete_for_user(args.username)
    ctx.audit.append(source="server", kind="admin_totp_reset",
                     details={"target": args.username, "via": "cli"})
    print(f"TOTP учётной записи {args.username} сброшен")


def cmd_run_api(args) -> None:
    from .api import create_station_app
    from .runner import serve
    cfg = _config(args.config)
    if not cfg.api.client_ca_file:
        raise SystemExit("api.client_ca_file обязателен: API работает только с mTLS")
    serve(create_station_app(_context(cfg)), cfg.api.endpoint, cfg.api.client_ca_file)


def cmd_run_panel(args) -> None:
    from .panel.app import create_panel_app
    from .retention import RetentionScheduler
    from .runner import serve
    cfg = _config(args.config)
    ctx = _context(cfg)
    scheduler = RetentionScheduler(ctx.retention, cfg.audit_purge_interval_s)
    scheduler.start()          # очистка журнала по сроку — в процессе панели
    try:
        serve(create_panel_app(ctx), cfg.panel.endpoint, None)
    finally:
        scheduler.stop()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="python -m keyauth.server")
    parser.add_argument("--config", default="", help="файл конфигурации сервера (JSON)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-keys").set_defaults(func=cmd_init_keys)
    p = sub.add_parser("create-admin")
    p.add_argument("username")
    p.add_argument("--role", choices=("admin", "auditor"), default="admin")
    p.set_defaults(func=cmd_create_admin)
    p = sub.add_parser("add-station")
    p.add_argument("cert", help="сертификат станции (PEM)")
    p.add_argument("--description", default="")
    p.set_defaults(func=cmd_add_station)
    p = sub.add_parser("pki-ca")
    p.add_argument("out_dir")
    p.set_defaults(func=cmd_pki_ca)
    p = sub.add_parser("pki-server")
    p.add_argument("ca_dir")
    p.add_argument("out_prefix")
    p.add_argument("--host", action="append", required=True, help="DNS-имя или IP (можно несколько)")
    p.set_defaults(func=cmd_pki_server)
    p = sub.add_parser("pki-station")
    p.add_argument("ca_dir")
    p.add_argument("station_id")
    p.add_argument("out_prefix")
    p.set_defaults(func=cmd_pki_station)
    sub.add_parser("verify-log").set_defaults(func=cmd_verify_log)
    sub.add_parser("purge-log").set_defaults(func=cmd_purge_log)
    sub.add_parser("anchor-log").set_defaults(func=cmd_anchor_log)
    p = sub.add_parser("verify-archive")
    p.add_argument("archive", help="файл архива журнала (.jsonl)")
    p.set_defaults(func=cmd_verify_archive)
    p = sub.add_parser("reset-totp")
    p.add_argument("username")
    p.set_defaults(func=cmd_reset_totp)
    sub.add_parser("run-api").set_defaults(func=cmd_run_api)
    sub.add_parser("run-panel").set_defaults(func=cmd_run_panel)
    args = parser.parse_args(argv)
    args.func(args)
