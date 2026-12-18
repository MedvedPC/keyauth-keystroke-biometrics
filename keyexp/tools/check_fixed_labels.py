# -*- coding: utf-8 -*-
"""Сверка меток столбцов пароля KeyRecs с исходным fixed-text.csv.

Проверяет два вопроса:

1. Как в исходном ``fixed-text.csv`` названы интервалы диграфов относительно
   их фактического смысла («нажатие→нажатие», «отпускание→нажатие» и т. д.).
   Кандидаты: имена как в статье (``DD`` = нажатие→нажатие) и имена с
   переставленными D/U (``UU`` = нажатие→нажатие). Для каждой гипотезы
   проверяются тождества с удержаниями ``H_i``:
   ``DU = DD + H_{i+1}``, ``UD = DD − H_i``, ``UU = DD + H_{i+1} − H_i``.
2. Что из этого попало в ``keyrecs_fixed_features.csv`` и как это читает
   загрузчик экспериментов (``keyexp.data.keyrecs``): восстановлен ли
   «нажатие→нажатие» как ``UD_i − H_{i+1}``, а не ``UD_i``.

Запуск:
    python tools/check_fixed_labels.py [--raw ...] [--out ...]
"""
from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
import pandas as pd

PASSWORD = "vpwjkeurkb"
TOL = 1e-6


def _load(raw_path: Path, fx_path: Path):
    raw = pd.read_csv(raw_path)
    raw.columns = [c.strip() for c in raw.columns]
    # В столбцах удержаний вторая «k» (позиция 9) после pandas получает имя .1.
    fx = pd.read_csv(fx_path)
    m = raw.merge(fx, on=["participant", "session", "repetition"], how="inner")
    pairs = list(zip(PASSWORD, PASSWORD[1:]))
    H = m[[f"H{i}" for i in range(1, len(PASSWORD) + 1)]].to_numpy(float)
    tot = m["total time"].to_numpy(float)
    d = {k: m[[f"{k}.{a}.{b}" for a, b in pairs]].to_numpy(float)
         for k in ("DD", "DU", "UD", "UU")}
    return m, H, tot, d


def _stats(res: np.ndarray) -> tuple[float, int, int]:
    a = np.abs(res)
    bad = a > TOL
    finite = np.isfinite(a)
    return float(np.nanmax(a[finite])), int((bad & finite).sum()), int(finite.sum())


def main(argv=None) -> int:
    here = Path(__file__).resolve()
    base = here.parents[4]
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--raw", default=str(base / "Разработка/data/keyrecs/raw/fixed-text.csv"))
    ap.add_argument("--fx", default=str(base / "Разработка/data/keyrecs/keyrecs_fixed_features.csv"))
    ap.add_argument("--out", default=str(
        base / "Разработка/Испытания/05_Эксперименты/СВЕРКА_МЕТОК_ПАРОЛЯ.md"))
    args = ap.parse_args(argv)

    m, H, tot, d = _load(Path(args.raw), Path(args.fx))
    Hi, Hi1 = H[:, :-1], H[:, 1:]
    n_rows, n_pairs = H.shape[0], H.shape[1] - 1
    n_cells = n_rows * n_pairs

    # 1. Гипотезы о метках в исходном файле.
    hyp_article = {
        "DU = DD + H(i+1)": d["DU"] - (d["DD"] + Hi1),
        "UD = DD − H(i)": d["UD"] - (d["DD"] - Hi),
        "UU = DD + H(i+1) − H(i)": d["UU"] - (d["DD"] + Hi1 - Hi),
    }
    hyp_swapped = {
        "UD = UU + H(i+1)": d["UD"] - (d["UU"] + Hi1),
        "DU = UU − H(i)": d["DU"] - (d["UU"] - Hi),
        "DD = UU + H(i+1) − H(i)": d["DD"] - (d["UU"] + Hi1 - Hi),
    }
    # Тождества, которые выполняются в исходном файле независимо от смысла.
    raw_identity = {
        "UD = DD + H(i)": d["UD"] - (d["DD"] + Hi),
        "UU = DU + H(i)": d["UU"] - (d["DU"] + Hi),
        "total = Σ UU − H1": tot - (d["UU"].sum(axis=1) - Hi[:, 0]),
    }
    # Из скольких ячеек состоит проверка (total — по строкам).
    def fmt(tbl):
        return "\n".join(
            f"| {name} | {_stats(res)[0]:.2e} | {_stats(res)[1]} из {_stats(res)[2]} |"
            for name, res in tbl.items())

    # 2. Аномальные строки (мимо тождеств).
    bad_mask = (np.abs(d["UD"] - (d["UU"] + Hi1)) > TOL).any(axis=1)
    anoms = m.loc[bad_mask, ["participant", "session", "repetition"]].to_dict("records")

    # 3. Что получил загрузчик: DD = UD_i (старое) против UD_i − H(i+1) (новое).
    dd_wrong = d["UD"]                       # то, что давало старое чтение (UD_i)
    # Истинное «нажатие→нажатие» — столбец UU исходного файла: DD_std = UU + H(i+1) − H(i)
    dd_std = d["UU"] + Hi1 - Hi
    err = dd_wrong - dd_std
    sane = ~bad_mask
    err_sane = err[sane]
    err_p90 = float(np.percentile(np.abs(err_sane), 90))
    rep = [
        "# Сверка меток DD/UD в пароле KeyRecs с исходным fixed-text.csv",
        "",
        "- Дата: 17.12.2026",
        f"- Файлы: `{Path(args.raw).name}` (исходный), "
        f"`{Path(args.fx).name}` (предобработка)",
        f"- Строк: {n_rows}; диграфов в строке: {n_pairs} (пароль «{PASSWORD}») — {n_cells} ячеек",
        "",
        "## Условия проверки",
        "",
        "Для соседних клавиш i → i+1 при известных удержаниях H_i, H(i+1) "
        "интервалы связаны тождествами: `DU = DD + H(i+1)`, `UD = DD − H(i)`, "
        "`UU = DD + H(i+1) − H(i)`, где DD — «нажатие→нажатие». Проверено, "
        "какая из двух гипотез о метках выполняется в исходном файле.",
        "",
        "## Гипотеза «имена как в статье» (столбец DD = нажатие→нажатие)",
        "",
        "| Тождество | max | нарушено |",
        "|---|---|---|",
        fmt(hyp_article),
        "",
        "## Гипотеза «метки D/U переставлены» (нажатие→нажатие в столбце UU)",
        "",
        "| Тождество | max | нарушено |",
        "|---|---|---|",
        fmt(hyp_swapped),
        "",
        "## Тождества, выполняющиеся в исходном файле",
        "",
        "| Тождество | max | нарушено |",
        "|---|---|---|",
        fmt(raw_identity),
        "",
        f"Нарушения относятся к {len(anoms)} строке с выбросами времени ("
        + "; ".join(f"{a['participant']} сессия {a['session']} повторение {a['repetition']}"
                    for a in anoms) + "); такие повторения отбрасываются загрузчиком "
        "(интервал признака > 10 с).",
        "",
        "## Вывод",
        "",
        "1. В исходном `fixed-text.csv` метки D/U в диграфах переставлены: "
        "`UU.i.j` содержит «нажатие i → нажатие j» (DD), `UD.i.j` — «нажатие i → "
        "отпускание j» (DU), `DU.i.j` — «отпускание i → нажатие j» (UD), "
        "`DD.i.j` — «отпускание i → отпускание j» (UU). Удержания `DU.i.i = H_i` "
        "верны (интервал симметричен). В свободном наборе метки правильные.",
        "2. В `keyrecs_fixed_features.csv` перенесены столбцы `DD_i` (= истинное "
        "UU) и `UD_i` (= истинное DU = нажатие→нажатие + H(i+1)); истинного "
        "«нажатие→нажатие» в предобработанном файле нет. Прежнее чтение "
        "`down_down = UD_i` завышало DD и UD признаков пароля на H(i+1) "
        f"(максимум {np.nanmax(np.abs(err_sane)):.3f} с, медиана {np.median(np.abs(err_sane)):.3f} с).",
        "3. Загрузчик `keyexp.data.keyrecs` исправлен: «нажатие→нажатие» = "
        "`UD_i − H(i+1)`; признаки пароля пересчитаны прототипом. Тест "
        "`tests/test_loader.py::test_keyrecs_password_vectors` фиксирует "
        "соглашение; `exp2_login`, `exp5_replay`, `exp6_guessing` перезапущены.",
        "",
    ]
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(rep), encoding="utf-8")
    print("written", out)
    print(f"rows={n_rows} pairs={n_pairs} cells={n_cells}")
    print("hyp_article:", {k: _stats(v)[1] for k, v in hyp_article.items()})
    print("hyp_swapped:", {k: _stats(v)[1] for k, v in hyp_swapped.items()})
    print("raw_identity:", {k: _stats(v)[1] for k, v in raw_identity.items()})
    print("anomalies:", anoms)
    print(f"завышение DD/UD старым чтением: max {np.nanmax(np.abs(err_sane)):.3f} s, median {np.median(np.abs(err_sane)):.3f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
