"""Сквозной прогон на синтетическом экспорте (б) keycollect с перекрёстным протоколом.

Проверяет, что эксперименты запускаются на собственном наборе без правок кода:
шаблон — переписывание сессий 1–2, проверка — пересказ сессий 3–4; эксперименты
с паролем пропускаются (в keycollect пароля нет).
"""
import csv
import json

import numpy as np

from keyexp.__main__ import main

CODES = ["KeyA", "KeyS", "KeyD", "KeyF", "KeyJ", "KeyK", "KeyL", "Space",
         "KeyE", "KeyR", "KeyI", "KeyO", "KeyN", "KeyT"]
COLS = ["participant", "session", "seq", "press_seq", "key", "code", "t_down_ms",
        "t_up_ms", "hold_ms", "hold_valid", "task", "kind", "role", "key_class",
        "repeat", "t_down_us", "t_up_us", "segment"]


def _write_export(path, rng, participants=3, keys_per_task=700, sessions=(1, 2, 3, 4)):
    rows = []
    for u in range(participants):
        pid = f"P0{u + 1}"
        hold_mu = rng.uniform(0.07, 0.14, len(CODES))
        dd_mu = rng.uniform(0.12, 0.30, len(CODES))
        for sess in sessions:
            for kind, text_id in (("copy", f"C{sess}"), ("retell", f"R{sess}")):
                t = 0.0
                for i in range(keys_per_task):
                    k = int(rng.integers(len(CODES)))
                    if i:
                        t += max(0.03, dd_mu[k] + rng.normal(0, 0.02))
                    hold = max(0.02, hold_mu[k] + rng.normal(0, 0.01))
                    td, tu = round(t * 1000), round((t + hold) * 1000)
                    rows.append([pid, sess, i, i, "x", CODES[k], td, tu, tu - td, 1,
                                 text_id, kind, "template" if sess <= 2 else "test",
                                 "", 0, td * 1000, tu * 1000, 0])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(COLS)
        w.writerows(rows)


def test_keycollect_cross_protocol_runs(tmp_path):
    rng = np.random.default_rng(11)
    export = tmp_path / "own_keystrokes.csv"
    _write_export(export, rng)
    out = tmp_path / "results"
    cfg = tmp_path / "own.toml"
    cfg.write_text(f'''
[general]
seed = 1
dataset = "keycollect_keystrokes"
data_dir = "{export.as_posix()}"
out_dir = "{out.as_posix()}"

[protocol]
enroll_sessions = [1, 2]
verify_sessions = [3, 4]
enroll_task = "transcription"
verify_task = "retelling"

[build]
calibration_quantile = 0.95

[classes_codes]
methods = ["manhattan_scaled"]

[continuous]
grid_window = [40]
grid_threshold = [0.5]
grid_decay = [0.9]
grid_block = [0.3]
''', encoding="utf-8")

    assert main(["run", "all", "--config", str(cfg), "--smoke"]) == 0
    # Эксперименты без пароля отработали …
    for name in ("exp3_classes_vs_codes", "exp4_continuous", "exp7_performance"):
        assert (out / name / "summary.json").is_file(), name
    # … а парольные пропущены.
    for name in ("exp2_login", "exp5_replay", "exp6_guessing"):
        assert not (out / name).exists(), name
    s3 = json.loads((out / "exp3_classes_vs_codes" / "summary.json").read_text(encoding="utf-8"))
    assert set(s3["eer"]) == {"classes@40", "codes@40"}
    env = json.loads((out / "exp3_classes_vs_codes" / "env.json").read_text(encoding="utf-8"))
    assert env["config"]["protocol"]["verify_task"] == "retelling"


def test_partial_data_skips_experiments(tmp_path):
    """Одна сессия на участника: эксперименты не падают, а пишут «недостаточно данных».

    Проверка найдена 13.12.2026: на первом реальном наборе (4 участника × 1 сессия)
    exp3 падал на пустом наборе окон, exp4 считал NaN, exp7 — StopIteration.
    """
    rng = np.random.default_rng(5)
    export = tmp_path / "own_keystrokes.csv"
    _write_export(export, rng, participants=2, keys_per_task=120, sessions=(1,))
    out = tmp_path / "results"
    cfg = tmp_path / "own.toml"
    cfg.write_text(f'''
[general]
seed = 1
dataset = "keycollect_keystrokes"
data_dir = "{export.as_posix()}"
out_dir = "{out.as_posix()}"

[protocol]
enroll_sessions = [1, 2]
verify_sessions = [3, 4]
enroll_task = "transcription"
verify_task = "transcription"

[classes_codes]
methods = ["manhattan_scaled"]

[continuous]
grid_window = [40]

[performance]
build_repeats = 5
score_repeats = 5
''', encoding="utf-8")

    assert main(["run", "all", "--config", str(cfg), "--smoke"]) == 0
    for name in ("exp3_classes_vs_codes", "exp4_continuous", "exp7_performance"):
        summary = (out / name / "summary.md").read_text(encoding="utf-8")
        assert "недостаточ" in summary.lower(), (name, summary)
    s3 = json.loads((out / "exp3_classes_vs_codes" / "summary.json").read_text(encoding="utf-8"))
    assert s3["eer"] == {"classes@40": None, "codes@40": None}
