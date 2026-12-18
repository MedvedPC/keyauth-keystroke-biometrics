"""Вывод результатов: таблицы CSV, графики PNG, сводки Markdown, сырьё в .npz.

Графики — для вставки в пояснительную записку: подписи осей и легенда на русском,
без заголовка на самой картинке (подпись «Рисунок N – …» ставится в тексте),
ширина 16 см, 300 dpi. Предлагаемые подписи рисунков собираются в ``figures.md``,
ключевые числа — в ``summary.md``. Сырые массивы оценок сохраняются в ``.npz``
(без pickle), чтобы перестроить графики без повторного прогона.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterable, Sequence

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

plt.rcParams.update({
    "font.family": "DejaVu Sans",   # содержит кириллицу
    "font.size": 10,
    "axes.grid": True,
    "grid.alpha": 0.3,
    "figure.dpi": 300,
    "savefig.dpi": 300,
})

_CM = 1.0 / 2.54
WIDTH_CM = 16.0


def figure(height_cm: float = 9.0):
    """Новая фигура шириной 16 см и осями (без заголовка)."""
    fig, ax = plt.subplots(figsize=(WIDTH_CM * _CM, height_cm * _CM))
    return fig, ax


def save_fig(fig, path: str | Path) -> Path:
    p = Path(path)
    fig.tight_layout()
    fig.savefig(p, bbox_inches="tight")
    plt.close(fig)
    return p


def save_csv(path: str | Path, header: Sequence[str], rows: Iterable[Sequence]) -> Path:
    p = Path(path)
    with open(p, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for row in rows:
            w.writerow(row)
    return p


def save_npz(path: str | Path, **arrays) -> Path:
    p = Path(path)
    np.savez_compressed(p, **arrays)
    return p


def save_json(path: str | Path, data) -> Path:
    p = Path(path)
    p.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return p


class Captions:
    """Собирает предлагаемые подписи рисунков и таблиц для вставки в записку."""

    def __init__(self) -> None:
        self._lines: list[str] = []

    def figure(self, filename: str, caption: str) -> None:
        self._lines.append(f"- `{filename}` — Рисунок N – {caption}")

    def table(self, filename: str, caption: str) -> None:
        self._lines.append(f"- `{filename}` — Таблица N – {caption}")

    def write(self, path: str | Path) -> Path:
        p = Path(path)
        text = "# Предлагаемые подписи рисунков и таблиц\n\n" + "\n".join(self._lines) + "\n"
        p.write_text(text, encoding="utf-8")
        return p


def write_markdown(path: str | Path, title: str, sections: list[tuple[str, str]]) -> Path:
    """Простая сводка Markdown: заголовок и пары (подзаголовок, текст)."""
    p = Path(path)
    parts = [f"# {title}\n"]
    for head, body in sections:
        parts.append(f"## {head}\n\n{body}\n")
    p.write_text("\n".join(parts), encoding="utf-8")
    return p


def fmt_pct(x: float) -> str:
    return f"{100 * x:.1f}%"
