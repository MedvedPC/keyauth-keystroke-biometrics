"""Сборка зависимостей службы станции.

`build_runtime()` связывает реальные (не тестовые) зависимости цикла службы:
конфигурацию станции (JSON) → хранилище ключа кэша (DPAPI) → файловый кэш
(AES-256-GCM + подпись Ed25519) → TLS-транспорт с взаимной аутентификацией →
очередь журнала аудита → SyncManager → ServiceRuntime с фабрикой
StationService.

Параметры станции задаются аргументами командной строки или переменными
окружения (аргументы приоритетнее):

    --config PATH        KEYAUTH_STATION_CONFIG   файл Config (JSON)
    --data-dir PATH      KEYAUTH_DATA_DIR         каталог кэша станции
    --sid S-1-5-...      KEYAUTH_USER_SID         SID учётной записи Windows
    --station-id ID      KEYAUTH_STATION_ID       идентификатор станции (CN)
    --username NAME      KEYAUTH_USER_NAME        имя учётной записи для экрана

Служба Windows (`win_service`) передаёт эти аргументы в `binPath` при
установке через `sc create`; ручной запуск — `python -m
keyauth.service.win_service --config ...` (в консоли, без SCM).
"""
from __future__ import annotations

import argparse
import os
from dataclasses import dataclass
from typing import Optional

from ..config import Config
from ..crypto.aes_gcm import AesGcmCipher
from ..crypto.ed25519 import Ed25519Verifier
from ..platform_.windows.clock import WindowsHighResClock
from ..platform_.windows.keystore import DpapiKeyStore
from ..platform_.windows.session import WindowsSessionController
from .audit import AuditLog, InMemoryAuditLog
from .cache import FileByteStore, StationCache
from .outbox import AuditOutbox
from .runtime import ServiceRuntime
from .station import StationService
from .sync import SyncManager
from .transport import HttpsTransport, load_key_password, make_client_ssl_context


@dataclass(frozen=True)
class StationParams:
    """Параметры станции для сборки службы."""

    config_path: str
    data_dir: str
    user_sid: str
    station_id: str
    username: str = ""

    def validate(self) -> None:
        if not self.config_path:
            raise ValueError("не задан --config (KEYAUTH_STATION_CONFIG)")
        if not self.data_dir:
            raise ValueError("не задан --data-dir (KEYAUTH_DATA_DIR)")
        if not self.user_sid:
            raise ValueError("не задан --sid (KEYAUTH_USER_SID)")
        if not self.station_id:
            raise ValueError("не задан --station-id (KEYAUTH_STATION_ID)")

    @classmethod
    def from_args(cls, argv: Optional[list[str]] = None) -> "StationParams":
        parser = argparse.ArgumentParser(prog="keyauth-station", add_help=False)
        parser.add_argument("--config", default=os.environ.get("KEYAUTH_STATION_CONFIG", ""))
        parser.add_argument("--data-dir", default=os.environ.get("KEYAUTH_DATA_DIR", ""))
        parser.add_argument("--sid", default=os.environ.get("KEYAUTH_USER_SID", ""))
        parser.add_argument("--station-id", default=os.environ.get("KEYAUTH_STATION_ID", ""))
        parser.add_argument("--username", default=os.environ.get("KEYAUTH_USER_NAME", ""))
        args, _unknown = parser.parse_known_args(argv)
        params = cls(config_path=args.config, data_dir=args.data_dir,
                     user_sid=args.sid, station_id=args.station_id,
                     username=args.username)
        params.validate()
        return params


def build_station_cache(store: FileByteStore, keystore: DpapiKeyStore,
                        config: Config, params: StationParams,
                        audit: AuditLog) -> StationCache:
    """Кэш станции с проверкой подписи сервера ключом из конфигурации."""
    return StationCache(
        store, AesGcmCipher(), keystore, Ed25519Verifier(),
        config.server.public_key_bytes(),
        user_id=params.user_sid, station_id=params.station_id, audit=audit)


@dataclass
class StationComponents:
    """Собранные зависимости станции: конфигурация, кэш, очередь, транспорт."""

    config: Config
    cache: StationCache
    outbox: AuditOutbox
    transport: HttpsTransport
    sync: SyncManager


def build_components(params: StationParams, *,
                     local_audit: Optional[AuditLog] = None) -> StationComponents:
    """Собирает зависимости станции без запуска цикла службы.

    Порядок сборки повторяет тестовый стенд (tests/test_end_to_end.py):
    сначала «загрузочный» кэш с локальным журналом — на нём поднимается
    очередь аудита (она сама читает своё состояние из кэша), затем рабочий
    кэш, который пишет события уже в очередь. Те же зависимости использует
    обвязка стенда (регистрация шаблона, проверка входа через экран).
    """
    config = Config.from_file(params.config_path)
    keystore = DpapiKeyStore()
    store = FileByteStore(params.data_dir)

    local = local_audit if local_audit is not None else InMemoryAuditLog()
    bootstrap = build_station_cache(store, keystore, config, params, local)
    outbox = AuditOutbox(bootstrap, config.server.outbox_max_events, local)
    cache = build_station_cache(store, keystore, config, params, outbox)

    key_password = load_key_password(config.server, keystore)
    context = make_client_ssl_context(config.server, key_password)
    transport = HttpsTransport(config.server, context)
    sync = SyncManager(cache, transport, outbox, params.user_sid, config)
    return StationComponents(config=config, cache=cache, outbox=outbox,
                             transport=transport, sync=sync)


def build_enrollment(params: StationParams, *,
                     local_audit: Optional[AuditLog] = None):
    """Клиент регистрации и собранные зависимости станции.

    Возвращает (EnrollmentClient, StationComponents): клиент пишет события
    аудита в общую очередь, а components.sync передаёт её на сервер.
    """
    from .enrollment import EnrollmentClient

    components = build_components(params, local_audit=local_audit)
    client = EnrollmentClient(
        components.cache, components.transport, components.outbox,
        params.user_sid, components.config.feature)
    return client, components


def build_runtime(params: StationParams, *,
                  local_audit: Optional[AuditLog] = None,
                  log=None) -> ServiceRuntime:
    """Собирает ServiceRuntime со всеми реальными зависимостями службы."""
    components = build_components(params, local_audit=local_audit)

    def station_factory() -> StationService:
        session = WindowsSessionController(
            username=params.username, user_sid=params.user_sid,
            audit=components.outbox, diag_dir=params.data_dir, log=log,
            desktop_left_timeout_s=components.config.desktop_left_timeout_s)
        station = StationService(
            config=components.config, cache=components.cache,
            clock=WindowsHighResClock(), session=session,
            audit=components.outbox, user_id=params.user_sid,
            station_id=params.station_id)
        # Повторная проверка после блокировки идёт через тот же координатор:
        # экран в сеансе пользователя → submit_verification → решение экрану.
        session.set_reverify_handler(
            lambda name, password, key_times: station.submit_verification(
                name, password, key_times))
        # Тайм-аут на защищённом столе Winlogon (Ctrl+Alt+Del): аудит и
        # завершение сеанса силами реактора координатора.
        session.set_desktop_timeout_handler(station.on_desktop_timeout)
        return station

    return ServiceRuntime(components.sync, components.outbox, station_factory)
