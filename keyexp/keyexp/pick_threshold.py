"""Выбор порога политики по ROC-кривой с ограничением FAR.

Порог `login_threshold` (и аналогичные) нельзя выбирать «на глаз»: при
известном распределении оценок «своих» и «чужих» вводов порог задаётся
допустимой вероятностью ложного доступа (FAR). Функция находит наименьший
порог, при котором FAR не превышает заданный, и сообщает получающийся FRR,
а также точку EER для сопоставления с литературой.

Оценки берутся из `keyexp` (эксперимент входа сохраняет `scores_<метод>.npz`
с массивами `genuine` и `impostor`).

Запуск:
    python -m keyexp.pick_threshold <путь к scores_*.npz> [--max-far 0.05]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import numpy as np


def roc_curve(genuine, impostor) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Порог, FAR и FRR на сетке значений оценок (векторизованно, O(n log n)).

    Приём — «оценка не меньше порога». FAR(thr) — доля «чужих» не ниже порога,
    FRR(thr) — доля «своих» ниже порога.
    """
    genuine = np.sort(np.asarray(genuine, dtype=float).ravel())
    impostor = np.sort(np.asarray(impostor, dtype=float).ravel())
    grid = np.unique(np.concatenate([genuine, impostor]))
    far = (impostor.size - np.searchsorted(impostor, grid, side="left")) / max(1, impostor.size)
    frr = np.searchsorted(genuine, grid, side="left") / max(1, genuine.size)
    return grid, far, frr


def pick_threshold(genuine, impostor, max_far: float = 0.05) -> dict:
    """Наименьший порог с FAR ≤ max_far; рядом — FRR и точка EER.

    Returns:
        dict с полями threshold, far, frr, eer, eer_threshold,
        n_genuine, n_impostor.
    """
    genuine = np.asarray(genuine, dtype=float).ravel()
    impostor = np.asarray(impostor, dtype=float).ravel()
    if genuine.size == 0 or impostor.size == 0:
        raise ValueError("нужны и «свои», и «чужие» оценки")
    if not 0.0 < max_far < 1.0:
        raise ValueError("max_far: ожидается (0, 1)")
    grid, far, frr = roc_curve(genuine, impostor)
    # сетка по возрастанию порога: FAR не растёт, поэтому берём первый подходящий
    ok = np.nonzero(far <= max_far)[0]
    idx = int(ok[0]) if ok.size else 0
    gap = np.abs(far - frr)
    eer_idx = int(np.argmin(gap))
    return {"threshold": round(float(grid[idx]), 4), "far": round(float(far[idx]), 4),
            "frr": round(float(frr[idx]), 4),
            "eer": round(float((far[eer_idx] + frr[eer_idx]) / 2), 4),
            "eer_threshold": round(float(grid[eer_idx]), 4),
            "n_genuine": int(genuine.size), "n_impostor": int(impostor.size)}


def load_scores(path: str | Path) -> tuple[np.ndarray, np.ndarray]:
    """Читает `scores_*.npz` эксперимента: массивы genuine и impostor."""
    data = np.load(str(path))
    return np.asarray(data["genuine"], float), np.asarray(data["impostor"], float)


def format_row(name: str, res: dict) -> str:
    return (f"| {name} | {res['n_genuine']} / {res['n_impostor']} | {res['threshold']:.3f} "
            f"| {res['far'] * 100:.2f} % | {res['frr'] * 100:.2f} % "
            f"| {res['eer'] * 100:.2f} % (порог {res['eer_threshold']:.3f}) |")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="keyexp.pick_threshold",
                                 description="Порог по ROC с ограничением FAR")
    ap.add_argument("scores", help="scores_<метод>.npz из эксперимента входа")
    ap.add_argument("--max-far", type=float, default=0.05, help="допустимый FAR (доля)")
    args = ap.parse_args(argv)
    try:
        genuine, impostor = load_scores(args.scores)
        res = pick_threshold(genuine, impostor, args.max_far)
    except (OSError, ValueError, KeyError) as exc:
        print(f"ошибка: {exc}", file=sys.stderr)
        return 2
    print(f"файл: {args.scores}; ограничение FAR ≤ {args.max_far * 100:.1f} %")
    print("| метод | свои / чужие | порог | FAR | FRR | EER (порог) |")
    print("|---|---|---|---|---|---|")
    print(format_row(Path(args.scores).stem, res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
