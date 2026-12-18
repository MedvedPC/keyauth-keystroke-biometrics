"""Конфигурация сервера управления.

Все пороги, лимиты и сроки сервера — здесь (файл JSON), а не в коде:
параметры TLS и адреса для API станций и веб-панели, сроки сеанса
администратора и ограничение попыток входа, параметры построения шаблона
(BuildConfig) и адаптации (AdaptConfig). Секретов в конфигурации нет:
пароль связки ключей сервера берётся из переменной окружения, имя которой
задано keyring_passphrase_env, либо запрашивается при запуске. Срок хранения
журнала (audit_retention_days, по умолчанию 365 дней — решение от
10.10.2026), каталог архива и период очистки — тоже здесь; параметры TOTP
администраторов — в PanelConfig.

Решающие параметры станций (пороги, окно, квоты) — в политике (Policy),
которую администратор выпускает в панели.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Mapping

from ..model.method import Method
from ..scoring.build import BuildConfig


def _from_mapping(cls, data: Mapping[str, Any] | None):
    data = dict(data or {})
    known = {f.name for f in fields(cls)}
    unknown = set(data) - known
    if unknown:
        raise ValueError(f"{cls.__name__}: неизвестные поля {sorted(unknown)}")
    return cls(**data)


@dataclass(frozen=True)
class TlsEndpoint:
    """Адрес и сертификат TLS одного приложения сервера."""
    host: str = "127.0.0.1"
    port: int = 8443
    cert_file: str = ""
    key_file: str = ""
    key_password_env: str = ""      # переменная окружения с паролем ключа TLS (если ключ зашифрован)

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host:
            raise ValueError("host: ожидается непустая строка")
        if not 1 <= self.port <= 65535:
            raise ValueError("port: ожидается 1..65535")


@dataclass(frozen=True)
class ApiConfig:
    """API рабочих станций: TLS с обязательным сертификатом клиента."""
    endpoint: TlsEndpoint = field(default_factory=TlsEndpoint)
    client_ca_file: str = ""            # CA, выпускающий сертификаты станций
    max_body_bytes: int = 4 * 1024 * 1024
    audit_batch_max: int = 500          # событий в одном пакете от станции
    audit_fields_max: int = 16          # полей в одном событии
    audit_value_max_len: int = 256      # длина строкового значения поля
    max_continuous_windows: int = 1000  # окон в одном запросе регистрации

    def __post_init__(self) -> None:
        if self.max_body_bytes < 1024:
            raise ValueError("max_body_bytes: ожидается >= 1024")
        for name in ("audit_batch_max", "audit_fields_max", "audit_value_max_len",
                     "max_continuous_windows"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name}: ожидается >= 1")

    @classmethod
    def from_dict(cls, d: Mapping[str, Any] | None) -> "ApiConfig":
        data = dict(d or {})
        data["endpoint"] = _from_mapping(TlsEndpoint, data.get("endpoint"))
        return _from_mapping(cls, data)


@dataclass(frozen=True)
class PanelConfig:
    """Веб-панель администратора."""
    endpoint: TlsEndpoint = field(default_factory=lambda: TlsEndpoint(port=8444))
    session_idle_s: int = 900           # тайм-аут бездействия сеанса
    session_max_s: int = 8 * 3600       # абсолютный срок сеанса
    login_max_failures: int = 5         # неудачных входов до блокировки
    login_lock_base_s: int = 60         # первая блокировка; далее удваивается
    login_lock_max_s: int = 3600        # верхняя граница блокировки
    password_min_length: int = 12
    scrypt_n: int = 2 ** 15             # параметры scrypt для паролей администраторов
    scrypt_r: int = 8
    scrypt_p: int = 1
    page_size: int = 50                 # записей журнала на странице
    secure_cookies: bool = True         # флаг Secure у cookie (выключать только в тестах)
    totp_required: bool = True          # второй фактор (TOTP) обязателен для всех администраторов
    totp_issuer: str = "keyauth"        # имя сервиса в приложении-аутентификаторе
    totp_stage_ttl_s: int = 300         # срок промежуточного этапа входа (пароль принят, код ещё нет)
    totp_window: int = 1                # допуск рассинхронизации часов, шагов по 30 с в каждую сторону

    def __post_init__(self) -> None:
        if self.session_idle_s < 60 or self.session_max_s < self.session_idle_s:
            raise ValueError("session_idle_s >= 60, session_max_s >= session_idle_s")
        if self.login_max_failures < 1:
            raise ValueError("login_max_failures: ожидается >= 1")
        if not 1 <= self.login_lock_base_s <= self.login_lock_max_s:
            raise ValueError("login_lock_base_s: ожидается 1..login_lock_max_s")
        if self.password_min_length < 8:
            raise ValueError("password_min_length: ожидается >= 8")
        if self.scrypt_n < 2 ** 14 or self.scrypt_n & (self.scrypt_n - 1):
            raise ValueError("scrypt_n: ожидается степень двойки >= 2^14")
        if self.scrypt_r < 1 or self.scrypt_p < 1:
            raise ValueError("scrypt_r, scrypt_p: ожидается >= 1")
        if not 1 <= self.page_size <= 500:
            raise ValueError("page_size: ожидается 1..500")
        if not isinstance(self.totp_issuer, str) or not 0 < len(self.totp_issuer) <= 32 \
                or ":" in self.totp_issuer:
            raise ValueError("totp_issuer: 1..32 символа без двоеточия")
        if not 60 <= self.totp_stage_ttl_s <= 1800:
            raise ValueError("totp_stage_ttl_s: ожидается 60..1800")
        if not 0 <= self.totp_window <= 2:
            raise ValueError("totp_window: ожидается 0..2")

    @classmethod
    def from_dict(cls, d: Mapping[str, Any] | None) -> "PanelConfig":
        data = dict(d or {})
        if "endpoint" in data:
            data["endpoint"] = _from_mapping(TlsEndpoint, data["endpoint"])
        return _from_mapping(cls, data)


@dataclass(frozen=True)
class AdaptConfig:
    """Параметры адаптации шаблона на сервере (решение от 10.10.2026).

    Пул пользователя = «якорь» (эталонные векторы регистрации, не вытесняются)
    + не более max_pool последних векторов успешных проверок. Перестройка —
    после накопления min_new новых векторов и не чаще min_interval_s; доля
    новых векторов в обучающей выборке не превышает max_new_share. Если центр
    нового шаблона удалён от центра якоря больше чем на max_drift (в единицах
    нормированного расстояния r масштабированной манхэттенской метрики),
    версия не выпускается и ждёт подтверждения администратора.
    """
    min_new: int = 10
    max_pool: int = 48
    max_new_share: float = 0.5
    min_interval_s: int = 3600
    max_drift: float = 0.5

    def __post_init__(self) -> None:
        if self.min_new < 1 or self.max_pool < self.min_new:
            raise ValueError("min_new >= 1, max_pool >= min_new")
        if not 0 < self.max_new_share < 1:
            raise ValueError("max_new_share: ожидается (0, 1)")
        if self.min_interval_s < 0:
            raise ValueError("min_interval_s: ожидается >= 0")
        if not self.max_drift > 0:
            raise ValueError("max_drift: ожидается > 0")


@dataclass(frozen=True)
class ServerConfig:
    db_path: str = "keyauth_server.db"
    keyring_path: str = "keyring.json"
    keyring_passphrase_env: str = "KEYAUTH_KEYRING_PASSPHRASE"
    api: ApiConfig = field(default_factory=ApiConfig)
    panel: PanelConfig = field(default_factory=PanelConfig)
    build: BuildConfig = field(default_factory=BuildConfig)
    adapt: AdaptConfig = field(default_factory=AdaptConfig)
    reenroll_ticket_ttl_s: int = 24 * 3600   # срок действия подтверждённого запроса
    audit_retention_days: int = 365          # срок хранения записей журнала в БД
    audit_archive_dir: str = "audit_archive" # архивы удалённых записей и контрольные точки
    audit_purge_interval_s: int = 24 * 3600  # период автоматической очистки (процесс панели)

    def __post_init__(self) -> None:
        if Method.MANHATTAN_SCALED.value not in self.build.methods:
            raise ValueError("build.methods: для адаптации нужен manhattan_scaled")
        if self.reenroll_ticket_ttl_s < 60:
            raise ValueError("reenroll_ticket_ttl_s: ожидается >= 60")
        if self.audit_retention_days < 1:
            raise ValueError("audit_retention_days: ожидается >= 1")
        if not self.audit_archive_dir:
            raise ValueError("audit_archive_dir: не задан каталог архива журнала")
        if self.audit_purge_interval_s < 60:
            raise ValueError("audit_purge_interval_s: ожидается >= 60")

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "ServerConfig":
        data = dict(d)
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"ServerConfig: неизвестные поля {sorted(unknown)}")
        data["api"] = ApiConfig.from_dict(data.get("api"))
        data["panel"] = PanelConfig.from_dict(data.get("panel"))
        data["build"] = BuildConfig.from_dict(data.get("build", {}))
        data["adapt"] = _from_mapping(AdaptConfig, data.get("adapt"))
        return cls(**data)

    @classmethod
    def from_file(cls, path: str | Path) -> "ServerConfig":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> dict:
        d = asdict(self)
        d["build"] = self.build.to_dict()
        return d
