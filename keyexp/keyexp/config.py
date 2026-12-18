"""Конфигурация экспериментов и воспроизводимость.

Все параметры эксперимента вынесены в ``experiments.toml`` (а не зашиты в код).
Воспроизводимость обеспечивается единым начальным значением генератора: каждый
эксперимент получает собственный независимый поток случайных чисел, выведенный
из общего seed и имени эксперимента (``SeedSequence``), поэтому любой эксперимент
воспроизводится как в составе всего набора, так и по отдельности.

Условия прогона (версии библиотек, SHA-256 входных файлов, копия конфигурации)
записываются в ``env.json`` рядом с результатами.
"""
from __future__ import annotations

import json
import platform
import sys
import tomllib
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np


@dataclass(frozen=True)
class ExperimentConfig:
    raw: dict[str, Any]
    path: Path

    @classmethod
    def load(cls, path: str | Path) -> "ExperimentConfig":
        p = Path(path)
        with open(p, "rb") as fh:
            data = tomllib.load(fh)
        return cls(data, p)

    # --- доступ к разделам ----------------------------------------------
    def section(self, name: str) -> dict[str, Any]:
        return dict(self.raw.get(name, {}))

    @property
    def seed(self) -> int:
        return int(self.raw["general"]["seed"])

    @property
    def data_dir(self) -> Path:
        return Path(self.raw["general"]["data_dir"])

    def out_dir(self, experiment: str) -> Path:
        base = Path(self.raw["general"]["out_dir"])
        d = base / experiment
        d.mkdir(parents=True, exist_ok=True)
        return d

    # --- генераторы случайных чисел -------------------------------------
    def rng(self, experiment: str) -> np.random.Generator:
        """Независимый поток для эксперимента: seed + имя эксперимента."""
        tag = zlib.crc32(experiment.encode("utf-8"))
        return np.random.default_rng(np.random.SeedSequence([self.seed, tag]))


def library_versions() -> dict[str, str]:
    """Версии ключевых библиотек и прототипа для отчёта."""
    import keyauth
    import numpy
    import scipy
    import sklearn

    return {
        "python": sys.version.split()[0],
        "numpy": numpy.__version__,
        "scipy": scipy.__version__,
        "scikit-learn": sklearn.__version__,
        "keyauth": getattr(keyauth, "__version__", "0.5.0"),
    }


def write_env(out_dir: Path, experiment: str, cfg: ExperimentConfig,
              input_hashes: dict[str, str], extra: dict | None = None) -> Path:
    """Пишет ``env.json`` с условиями прогона рядом с результатами."""
    env = {
        "experiment": experiment,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seed": cfg.seed,
        "platform": platform.platform(),
        "note": "числа производительности относятся к среде, указанной в platform; "
                "для записки их нужно получить тем же скриптом на целевом стенде",
        "libraries": library_versions(),
        "input_sha256": input_hashes,
        "config": cfg.raw,
    }
    if extra:
        env["extra"] = extra
    path = out_dir / "env.json"
    path.write_text(json.dumps(env, ensure_ascii=False, indent=2), encoding="utf-8")
    return path
