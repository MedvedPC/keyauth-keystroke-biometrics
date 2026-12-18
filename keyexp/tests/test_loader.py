"""Тесты загрузчика KeyRecs и адаптеров keycollect на синтетических файлах."""
import csv

import numpy as np
import pandas as pd
import pytest

from keyauth.events import KeyEvent
from keyauth.keyclasses import KeyClass

from keyexp.data import KeyRecsDataset, KeycollectDataset, code_to_class, code_to_key, load_keyevents

L = 10


def _write_keystrokes(path, rows, extra_cols=None):
    base = ["participant", "session", "seq", "press_seq", "key", "code",
            "t_down_ms", "t_up_ms", "hold_ms", "hold_valid"]
    cols = base + (extra_cols or [])
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        w.writerows(rows)


def _make_keyrecs(dirpath, bad_rep=True):
    # Нажатия: два участника, две сессии; простая последовательность кодов.
    seq_codes = ["KeyW", "KeyE", "Space", "KeyT", "Semicolon"]
    rows = []
    for pid in ("p001", "p002"):
        for sess in (1, 2):
            t = 0
            for i, code in enumerate(seq_codes * 3):   # 15 нажатий
                td = t
                tu = t + 100
                rows.append([pid, sess, i, i, code.lower(), code, td, tu, 100, 1])
                t += 150
    _write_keystrokes(dirpath / "keyrecs_keystrokes.csv", rows)

    # Пароль: столбцы по соглашению KeyRecs: UD_i = «нажатие i → отпускание i+1»
    # (= нажатие→нажатие + H_{i+1}), DD_i = «отпускание i → отпускание i+1»
    # (метки D/U в диграфах исходного fixed-text.csv переставлены).
    H = np.linspace(0.08, 0.12, L)
    down_down = np.linspace(0.15, 0.20, L - 1)
    fx_rows = []
    for pid in ("p001", "p002"):
        for sess in (1, 2):
            for rep in range(8):
                rec = {"participant": pid, "session": sess, "repetition": rep}
                for i in range(L):
                    rec[f"H{i + 1}"] = float(H[i])
                for i in range(L - 1):
                    dd_nn = float(down_down[i])
                    rec[f"UD{i + 1}"] = dd_nn + float(H[i + 1])     # нажатие i → отпускание i+1
                    rec[f"DD{i + 1}"] = dd_nn + float(H[i + 1]) - float(H[i])  # отпускание i → отпускание i+1
                fx_rows.append(rec)
    df = pd.DataFrame(fx_rows)
    if bad_rep:
        bad = df.iloc[0].copy()
        bad["H1"] = 5.0            # удержание > 3 с -> повторение отбраковывается
        df = pd.concat([df, pd.DataFrame([bad])], ignore_index=True)
    cols = (["participant", "session", "repetition"]
            + [f"H{i}" for i in range(1, L + 1)]
            + [c for i in range(1, L) for c in (f"DD{i}", f"UD{i}")])
    df[cols].to_csv(dirpath / "keyrecs_fixed_features.csv", index=False)


def test_keyrecs_basics(tmp_path):
    _make_keyrecs(tmp_path)
    ds = KeyRecsDataset(tmp_path)
    assert ds.participants() == ["p001", "p002"]
    assert ds.sessions("p001") == [1, 2]
    assert ds.tasks("p001", 1) == ["transcription"]
    assert ds.has_password


def test_keyrecs_event_stream_units(tmp_path):
    _make_keyrecs(tmp_path)
    ds = KeyRecsDataset(tmp_path)
    ev_cls = ds.event_stream("p001", 1, "classes")
    ev_cod = ds.event_stream("p001", 1, "codes")
    assert ev_cls and ev_cod
    # Отсортировано по времени, есть нажатия и отпускания.
    assert all(ev_cls[i].t <= ev_cls[i + 1].t for i in range(len(ev_cls) - 1))
    # Класс KeyW -> LEFT_TOP; Semicolon -> RIGHT_HOME (ж, OEM-клавиша); код сохраняет саму клавишу.
    down_classes = {e.key_class for e in ev_cls if e.is_down}
    assert KeyClass.LEFT_TOP in down_classes and KeyClass.RIGHT_HOME in down_classes
    assert code_to_class("KeyW") is KeyClass.LEFT_TOP
    assert code_to_class("Semicolon") is KeyClass.RIGHT_HOME
    assert code_to_key("KeyW").name == "KeyW"


def test_keyrecs_password_vectors(tmp_path):
    _make_keyrecs(tmp_path)
    ds = KeyRecsDataset(tmp_path)
    vecs, dropped = ds.password_vectors_counted("p001", 1)
    assert vecs.shape[1] == 3 * L - 2
    assert vecs.shape[0] == 8          # 8 валидных
    assert dropped == 1                # одно дефектное повторение отброшено
    # H восстановлено верно (первые L признаков).
    assert np.allclose(vecs[0, :L], np.linspace(0.08, 0.12, L), atol=1e-6)
    # DD (нажатие→нажатие) восстановлено как UD − H_{i+1}.
    assert np.allclose(vecs[0, L:2 * L - 1], np.linspace(0.15, 0.20, L - 1), atol=1e-6)
    # UD (отпускание→нажатие) = DD − H_i.
    assert np.allclose(vecs[0, 2 * L - 1:],
                       np.linspace(0.15, 0.20, L - 1) - np.linspace(0.08, 0.12, L)[:-1],
                       atol=1e-6)


def test_keycollect_keyevents_roundtrip(tmp_path):
    # Экспорт (а): файл задания + tasks.csv.
    evpath = tmp_path / "p001_s1_1.csv"
    with open(evpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["key_class", "is_down", "t", "injected"])
        w.writerow([int(KeyClass.LEFT_TOP), 1, "0.0000000", 0])
        w.writerow([int(KeyClass.LEFT_TOP), 0, "0.1000000", 0])
        w.writerow([int(KeyClass.SPACE), 1, "0.2000000", 0])
        w.writerow([int(KeyClass.SPACE), 0, "0.3000000", 0])
    loaded = load_keyevents(evpath)
    assert len(loaded) == 4 and loaded[0].key_class is KeyClass.LEFT_TOP

    with open(tmp_path / "tasks.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["participant", "session", "task", "kind", "role", "file", "keyboard"])
        w.writerow(["p001", 1, "C1", "copy", "template", "p001_s1_1.csv", "external"])
    ds = KeycollectDataset.from_keyevents_dir(tmp_path)
    assert ds.participants() == ["p001"]
    assert not ds.has_password and not ds.supports_codes
    assert ds.tasks("p001", 1) == ["transcription"]      # kind copy -> transcription
    assert ds.keyboard("p001") == "external"
    assert len(ds.event_stream("p001", 1, "classes")) == 4
    with pytest.raises(NotImplementedError):
        ds.event_stream("p001", 1, "codes")       # кодов в экспорте (а) нет


def test_keycollect_keystrokes_tasks(tmp_path):
    # Экспорт (б): task — идентификатор текста, вид задания — столбец kind.
    rows = []
    for kind, text_id in (("copy", "C1"), ("retell", "R1")):
        for i, code in enumerate(["KeyA", "KeyB", "Space"]):
            rows.append(["p001", 1, i, i, code.lower(), code, i * 100, i * 100 + 80, 80, 1,
                         text_id, kind, "template"])
    p = tmp_path / "export.csv"
    _write_keystrokes(p, rows, extra_cols=["task", "kind", "role"])
    ds = KeycollectDataset.from_keystrokes_csv(p)
    assert ds.supports_codes
    assert set(ds.tasks("p001", 1)) == {"transcription", "retelling"}
    only = ds.event_stream("p001", 1, "classes", task="transcription")
    both = ds.event_stream("p001", 1, "classes")
    assert len(both) == 2 * len(only)
    # Задания склеены с паузой, а не наложены по времени.
    assert both[len(only)].t - both[len(only) - 1].t >= 10.0 - 1e-9
    codes = ds.event_stream("p001", 1, "codes", task="retelling")
    assert {e.key_class.name for e in codes} == {"KeyA", "KeyB", "Space"}
