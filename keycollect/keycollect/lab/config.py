"""Конфигурация экспериментатора (keycollect.lab) — JSON с проверкой значений."""
from __future__ import annotations

import datetime as _dt
import json
from dataclasses import dataclass, fields
from pathlib import Path

MAX_CONFIG_BYTES = 64 * 1024


@dataclass(frozen=True)
class LabConfig:
    """Параметры импорта, экспорта и хранения у экспериментатора."""
    retention_until: str = "2027-01-31"
    require_paper_consent: bool = True
    max_package_bytes: int = 64 * 1024 * 1024
    # Экспорт.
    max_hold_ms: int = 3000            # как --max-hold-ms в keyrecs_preprocess.py
    resume_gap_s: float = 10.0         # разрыв во времени между сегментами прерванного задания
    keep_autorepeat: bool = True       # экспорт (а): события автоповтора как у хука станции
    # Ключ экспериментатора (scrypt).
    scrypt_n: int = 2 ** 17
    scrypt_r: int = 8
    scrypt_p: int = 1

    def __post_init__(self) -> None:
        try:
            _dt.date.fromisoformat(self.retention_until)
        except (TypeError, ValueError) as exc:
            raise ValueError("retention_until: ожидается дата ГГГГ-ММ-ДД") from exc
        for name in ("require_paper_consent", "keep_autorepeat"):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(f"{name}: ожидается bool")
        checks = {"max_package_bytes": (1024, 1 << 30), "max_hold_ms": (1, 60000),
                  "scrypt_r": (1, 64), "scrypt_p": (1, 16)}
        for name, (lo, hi) in checks.items():
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"{name}: ожидается целое [{lo}, {hi}]")
        n = self.scrypt_n
        if isinstance(n, bool) or not isinstance(n, int) or n < 2 ** 14 or n & (n - 1):
            raise ValueError("scrypt_n: ожидается степень двойки не меньше 2^14")
        g = self.resume_gap_s
        if isinstance(g, bool) or not isinstance(g, (int, float)) or not 2.5 <= g <= 3600:
            raise ValueError("resume_gap_s: ожидается [2.5, 3600] (больше паузы 2 с признаков)")

    def retention_date(self) -> _dt.date:
        return _dt.date.fromisoformat(self.retention_until)

    @classmethod
    def from_file(cls, path: str | Path | None) -> "LabConfig":
        """Читает конфигурацию; без файла — значения по умолчанию."""
        if not path:
            return cls()
        p = Path(path)
        if p.stat().st_size > MAX_CONFIG_BYTES:
            raise ValueError("config: файл слишком большой")
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("config: ожидается объект JSON")
        unknown = set(data) - {f.name for f in fields(cls)}
        if unknown:
            raise ValueError(f"config: неизвестные поля {sorted(unknown)}")
        return cls(**data)
