"""Конфигурация программы сбора (участник) — JSON, проверка значений.

Все длительности, пути, лимиты и сроки задаются здесь, а не в коде.
Конфигурация экспериментатора — keycollect.lab.config.
"""
from __future__ import annotations

import base64
import binascii
import datetime as _dt
import json
from dataclasses import asdict, dataclass, fields
from pathlib import Path

MAX_CONFIG_BYTES = 64 * 1024


def _check_range(name: str, value: object, lo: float, hi: float) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name}: ожидается число")
    if not lo <= value <= hi:
        raise ValueError(f"{name}: ожидается [{lo}, {hi}]")


def decode_public_key(text: str) -> bytes:
    """Декодирует открытый ключ X25519 экспериментатора из base64.

    Raises:
        ValueError: если строка не base64 или длина ключа не 32 байта.
    """
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("lab_public_key: ожидается base64") from exc
    if len(raw) != 32:
        raise ValueError("lab_public_key: ожидается ключ X25519 (32 байта)")
    return raw


@dataclass(frozen=True)
class CollectConfig:
    """Параметры программы сбора участника.

    Пустые пути texts_path/consent_path означают встроенные файлы пакета;
    пустой data_dir — каталог по умолчанию (%LOCALAPPDATA%\\keycollect).
    """
    lab_public_key: str = ""
    texts_path: str = ""
    consent_path: str = ""
    consent_version: str = "1"
    data_dir: str = ""
    retention_until: str = "2027-01-31"
    # Задания (секунды).
    copy_duration_s: int = 480
    copy_grace_s: int = 180
    min_paragraph_fraction: float = 0.5
    read_min_s: int = 45
    read_max_s: int = 90
    retell_duration_s: int = 480
    retell_grace_s: int = 60
    retell_min_s: int = 180            # досрочное завершение: не раньше, с
    retell_min_chars: int = 150        # и не меньше набранных символов
    warmup_enabled: bool = True
    # Сессии.
    sessions_total: int = 4
    min_hours_between_sessions: float = 12.0
    # Запись.
    flush_interval_s: float = 2.0
    flush_max_events: int = 64
    max_events_per_task: int = 60000
    max_paragraph_chars: int = 5000
    max_record_bytes: int = 32 * 1024 * 1024
    max_package_bytes: int = 64 * 1024 * 1024
    # Окружение.
    required_layout_lang: int = 0x0419
    capture_method: str = "subclass"
    pause_on_focus_loss: bool = True
    allow_non_windows_dev: bool = False

    def __post_init__(self) -> None:
        _check_range("copy_duration_s", self.copy_duration_s, 10, 3600)
        _check_range("copy_grace_s", self.copy_grace_s, 0, 1800)
        _check_range("min_paragraph_fraction", self.min_paragraph_fraction, 0.0, 1.0)
        _check_range("read_min_s", self.read_min_s, 0, 600)
        _check_range("read_max_s", self.read_max_s, 1, 1200)
        if self.read_min_s > self.read_max_s:
            raise ValueError("read_min_s: ожидается не больше read_max_s")
        _check_range("retell_duration_s", self.retell_duration_s, 10, 3600)
        _check_range("retell_grace_s", self.retell_grace_s, 0, 1800)
        _check_range("retell_min_s", self.retell_min_s, 0, 3600)
        _check_range("retell_min_chars", self.retell_min_chars, 0, 100000)
        _check_range("sessions_total", self.sessions_total, 1, 4)
        _check_range("min_hours_between_sessions", self.min_hours_between_sessions, 0, 24 * 14)
        _check_range("flush_interval_s", self.flush_interval_s, 0.1, 60)
        _check_range("flush_max_events", self.flush_max_events, 1, 10000)
        _check_range("max_events_per_task", self.max_events_per_task, 100, 10_000_000)
        _check_range("max_paragraph_chars", self.max_paragraph_chars, 100, 100_000)
        _check_range("max_record_bytes", self.max_record_bytes, 1024, 1 << 30)
        _check_range("max_package_bytes", self.max_package_bytes, 1024, 1 << 30)
        _check_range("required_layout_lang", self.required_layout_lang, 0, 0xFFFF)
        for name in ("warmup_enabled", "pause_on_focus_loss", "allow_non_windows_dev"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name}: ожидается bool")
        for name in ("lab_public_key", "texts_path", "consent_path", "consent_version",
                     "data_dir", "retention_until", "capture_method"):
            if not isinstance(getattr(self, name), str):
                raise ValueError(f"{name}: ожидается строка")
        if not self.consent_version or len(self.consent_version) > 32:
            raise ValueError("consent_version: ожидается непустая строка до 32 символов")
        if self.capture_method not in ("subclass", "tk"):
            raise ValueError("capture_method: ожидается subclass или tk")
        self.retention_date()
        if self.lab_public_key:
            decode_public_key(self.lab_public_key)

    def retention_date(self) -> _dt.date:
        """Дата, после которой данные участника удаляются."""
        try:
            return _dt.date.fromisoformat(self.retention_until)
        except ValueError as exc:
            raise ValueError("retention_until: ожидается дата ГГГГ-ММ-ДД") from exc

    def public_key_bytes(self) -> bytes:
        """Открытый ключ экспериментатора; ValueError, если не задан."""
        if not self.lab_public_key:
            raise ValueError("lab_public_key не задан: программа не может готовить пакеты")
        return decode_public_key(self.lab_public_key)

    @classmethod
    def from_dict(cls, data: object) -> "CollectConfig":
        """Создаёт конфигурацию из словаря; лишние поля запрещены."""
        if not isinstance(data, dict):
            raise ValueError("config: ожидается объект JSON")
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"config: неизвестные поля {sorted(unknown)}")
        return cls(**data)

    @classmethod
    def from_file(cls, path: str | Path) -> "CollectConfig":
        """Читает конфигурацию из файла JSON с ограничением размера."""
        p = Path(path)
        if p.stat().st_size > MAX_CONFIG_BYTES:
            raise ValueError("config: файл слишком большой")
        return cls.from_dict(json.loads(p.read_text(encoding="utf-8")))

    def to_dict(self) -> dict:
        return asdict(self)
