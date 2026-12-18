"""Статическая конфигурация прототипа.

Параметры, влияющие на решение о подлинности (пороги, размер окна, число
эталонных образцов, лимит неудач), вынесены в Policy (keyauth.model.policy):
её выпускает и подписывает сервер. Здесь — только локальные/статические
настройки: константы извлечения признаков, версия таблицы классов клавиш и
параметры связи с сервером (ServerLinkConfig). Config при необходимости несёт
Policy по умолчанию для автономного запуска.

fail_closed_without_policy — поведение, когда политика в кэше испорчена или
отсутствует и сервер недоступен: флаг fail_closed_on_corrupt_cache из политики
прочитать нельзя, поэтому действует это локальное значение (по умолчанию —
закрытый отказ).
"""
from __future__ import annotations

import base64
import binascii
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .model.policy import Policy


@dataclass(frozen=True)
class FeatureConfig:
    # Удержание больше порога считаем потерянным отпусканием (секунды).
    max_hold_s: float = 3.0
    # Удержание <= порога считаем автоповтором и помечаем недостоверным.
    autorepeat_hold_s: float = 0.0
    # Непрерывный режим: интервал между соседними нажатиями больше порога
    # считаем паузой в наборе, пара в признаки окна не входит (секунды).
    max_interval_s: float = 2.0

    def __post_init__(self) -> None:
        if not 0 < self.max_hold_s <= 60:
            raise ValueError("max_hold_s: ожидается (0, 60]")
        if not 0 <= self.autorepeat_hold_s < self.max_hold_s:
            raise ValueError("autorepeat_hold_s: ожидается [0, max_hold_s)")
        if not 0 < self.max_interval_s <= 60:
            raise ValueError("max_interval_s: ожидается (0, 60]")


@dataclass(frozen=True)
class ServerLinkConfig:
    """Связь станции с сервером управления (TLS с взаимной аутентификацией).

    Пути — к сертификату CA стенда, сертификату станции и её закрытому ключу
    (зашифрованный PEM); пароль ключа хранится отдельно, защищённым DPAPI
    (key_password_file, keyauth.service.transport). server_public_key —
    открытый ключ Ed25519 сервера (base64, выводится командой init-keys),
    которым станция проверяет подписи шаблонов и политик; задаётся при
    установке.
    """
    host: str = "127.0.0.1"
    port: int = 8443
    server_public_key: str = ""
    ca_file: str = ""
    cert_file: str = ""
    key_file: str = ""
    key_password_file: str = ""
    timeout_s: float = 10.0            # тайм-аут запроса к серверу
    max_response_bytes: int = 8 * 1024 * 1024
    sync_interval_s: int = 300         # период фоновой синхронизации
    outbox_max_events: int = 5000      # лимит очереди событий аудита для сервера
    audit_batch_max: int = 200         # событий в одном пакете на сервер

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host:
            raise ValueError("server.host: ожидается непустая строка")
        if not 1 <= self.port <= 65535:
            raise ValueError("server.port: ожидается 1..65535")
        if not 0 < self.timeout_s <= 300:
            raise ValueError("server.timeout_s: ожидается (0, 300]")
        if self.max_response_bytes < 1024:
            raise ValueError("server.max_response_bytes: ожидается >= 1024")
        if self.sync_interval_s < 1:
            raise ValueError("server.sync_interval_s: ожидается >= 1")
        if self.outbox_max_events < 10:
            raise ValueError("server.outbox_max_events: ожидается >= 10")
        if not 1 <= self.audit_batch_max <= self.outbox_max_events:
            raise ValueError("server.audit_batch_max: ожидается 1..outbox_max_events")
        if self.server_public_key:
            self.public_key_bytes()

    def public_key_bytes(self) -> bytes:
        """Открытый ключ сервера (32 байта); ValueError, если не задан или неверен."""
        try:
            raw = base64.b64decode(self.server_public_key, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("server.server_public_key: ожидается base64") from exc
        if len(raw) != 32:
            raise ValueError("server.server_public_key: ожидается ключ Ed25519 (32 байта)")
        return raw


@dataclass(frozen=True)
class Config:
    feature: FeatureConfig = field(default_factory=FeatureConfig)
    policy: Policy = field(default_factory=Policy)
    keyclass_table_version: int = 1
    server: ServerLinkConfig = field(default_factory=ServerLinkConfig)
    fail_closed_without_policy: bool = True
    # Вариант 1 защиты от Ctrl+Alt+Del: сколько допустимо оставаться вне
    # рабочего стола проверки (защищённый стол Winlogon или иной входной
    # рабочий стол), после чего служба завершает сеанс пользователя.
    desktop_left_timeout_s: float = 45.0

    def __post_init__(self) -> None:
        if not 0 < float(self.desktop_left_timeout_s) <= 3600:
            raise ValueError("desktop_left_timeout_s: ожидается (0, 3600]")

    @classmethod
    def default(cls) -> "Config":
        return cls()

    @classmethod
    def from_dict(cls, d: dict) -> "Config":
        known = {"feature", "policy", "keyclass_table_version", "server",
                 "fail_closed_without_policy", "desktop_left_timeout_s"}
        unknown = set(d) - known
        if unknown:
            raise ValueError(f"config: неизвестные поля {sorted(unknown)}")
        feat = FeatureConfig(**d.get("feature", {}))
        pol = Policy.from_dict(d["policy"]) if "policy" in d else Policy()
        fail_closed = d.get("fail_closed_without_policy", True)
        if not isinstance(fail_closed, bool):
            raise ValueError("fail_closed_without_policy: ожидается bool")
        timeout = d.get("desktop_left_timeout_s", 45.0)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("desktop_left_timeout_s: ожидается число")
        return cls(
            feature=feat,
            policy=pol,
            keyclass_table_version=d.get("keyclass_table_version", 1),
            server=ServerLinkConfig(**d.get("server", {})),
            fail_closed_without_policy=fail_closed,
            desktop_left_timeout_s=float(timeout),
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "Config":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)

    def to_dict(self) -> dict:
        return {
            "feature": asdict(self.feature),
            "policy": self.policy.to_dict(),
            "keyclass_table_version": self.keyclass_table_version,
            "server": asdict(self.server),
            "fail_closed_without_policy": self.fail_closed_without_policy,
            "desktop_left_timeout_s": self.desktop_left_timeout_s,
        }
