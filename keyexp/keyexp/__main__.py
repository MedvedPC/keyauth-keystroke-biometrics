"""Запуск набора экспериментов главы 3.

    python -m keyexp run all            # весь набор
    python -m keyexp run exp2_login     # один эксперимент
    python -m keyexp list               # перечень экспериментов
    python -m keyexp run all --smoke    # быстрый прогон (малые параметры)
    python -m keyexp run all --config other.toml

Параметры берутся из experiments.toml (по умолчанию рядом с пакетом). Флаг
--smoke подменяет тяжёлые параметры на малые для проверки работоспособности.
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from .config import ExperimentConfig
from .dataset_factory import make_dataset
from .experiments import NEEDS_PASSWORD, ORDER, REGISTRY

_DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "experiments.toml"


def _apply_smoke(cfg: ExperimentConfig) -> ExperimentConfig:
    raw = cfg.raw
    raw.setdefault("login", {}).update({"bootstrap": 50, "n_reference_grid": [5, 12, 20]})
    raw.setdefault("classes_codes", {}).update({"bootstrap": 50, "window_sizes": [40, 80]})
    raw.setdefault("continuous", {}).update(
        {"sensitivity_impostors": 5, "max_impostor_keystrokes": 300,
         "prefix_min": 200, "prefix_max": 400})
    raw.setdefault("replay", {}).update({"attacks_per_user": 5})
    raw.setdefault("guessing", {}).update({"population_size": 20000, "chunk": 20000})
    raw.setdefault("performance", {}).update({"build_repeats": 5, "score_repeats": 100})
    raw.setdefault("_smoke", {})["participants_limit"] = 12
    return cfg


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="keyexp")
    sub = parser.add_subparsers(dest="cmd", required=True)
    run_p = sub.add_parser("run", help="запустить эксперимент(ы)")
    run_p.add_argument("target", help="all или имя эксперимента")
    run_p.add_argument("--config", default=str(_DEFAULT_CONFIG))
    run_p.add_argument("--smoke", action="store_true", help="быстрый прогон на малых параметрах")
    sub.add_parser("list", help="перечень экспериментов")
    args = parser.parse_args(argv)

    if args.cmd == "list":
        for name in ORDER:
            print(name)
        return 0

    cfg = ExperimentConfig.load(args.config)
    if args.smoke:
        cfg = _apply_smoke(cfg)
    dataset = make_dataset(cfg)

    if args.target == "all":
        targets = list(ORDER)
    elif args.target in REGISTRY:
        targets = [args.target]
    else:
        print(f"неизвестный эксперимент: {args.target}", file=sys.stderr)
        return 2

    for name in targets:
        if name in NEEDS_PASSWORD and not dataset.has_password:
            print(f"[keyexp] {name}: пропущен — в наборе {dataset.name} нет задания с паролем",
                  flush=True)
            continue
        t0 = time.perf_counter()
        print(f"[keyexp] {name} …", flush=True)
        summary = REGISTRY[name](cfg, dataset)
        dt = time.perf_counter() - t0
        print(f"[keyexp] {name}: готово за {dt:.1f} с -> {cfg.out_dir(name)}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
