"""Экспорт (а) в формат keyauth и (б) в формат предобработки KeyRecs."""
import csv
import datetime as dt
import gzip
import io

import pytest
from keyauth.config import FeatureConfig
from keyauth.events import KeyEvent
from keyauth.features.common import HoldFlag, pair_events
from keyauth.features.continuous import extract_window, iter_windows
from keyauth.keyclasses import KeyClass, classify_vk

from keycollect.crypto import IntegrityError
from keycollect.events import RawKeyEvent, encode_item, Marker, Mark
from keycollect.lab.check import check_store
from keycollect.lab.export_keyauth import export_keyauth, load_keyevents, to_keyevents
from keycollect.lab.export_keyrecs import (COLUMNS, KEYRECS_COLUMNS, build_csv_gz, export_keyrecs,
                                           keystroke_rows, read_encrypted_export)
from keycollect.lab.keymap import KEYRECS_CODES, scan_to_keyrecs_code, vk_to_keyrecs_code
from keycollect.lab.registry import LabStore
from helpers import run_session
from synthetic import KEYS, autorepeat, type_text

FREQ = 10_000_000
# Порядок столбцов keyrecs_keystrokes.csv.gz из keyrecs_preprocess.build_keystrokes
KEYRECS_PREPROCESS_ORDER = ["participant", "session", "seq", "press_seq", "key", "code",
                            "t_down_ms", "t_up_ms", "hold_ms", "hold_valid"]


def entry_from(items, kind="copy", capture="fake", segs=None):
    chunks = [{"seg": 0 if segs is None else segs, "freq": FREQ,
               "items": [encode_item(i) for i in items]}]
    return {"task": "C1", "complete": True, "chunks": chunks, "sha256": "",
            "header": {"session": 1, "task": "C1", "kind": kind, "role": "template",
                       "capture_method": capture}}


def raw_text_events(text, seed=3):
    evs, _ = type_text(text, 1_000_000, FREQ, seed=seed)
    return evs


def test_export_a_matches_direct_keyauth_features():
    text = "Облака появляются там, где воздух становится холоднее. Капли в облаке малы."
    evs = raw_text_events(text)
    exported = to_keyevents(entry_from([Marker(Mark.TASK_START, 1_000_000)] + evs), True, 10.0)
    t0 = 1_000_000
    direct = sorted((KeyEvent(classify_vk(e.vk), e.is_down, (e.t_ticks - t0) / FREQ)
                     for e in evs if isinstance(e, RawKeyEvent)), key=lambda e: e.t)
    assert [(e.key_class, e.is_down) for e in exported] == [(e.key_class, e.is_down) for e in direct]
    assert all(abs(a.t - b.t) < 1e-9 for a, b in zip(exported, direct))
    cfg = FeatureConfig()
    got, want = extract_window(exported, cfg), extract_window(direct, cfg)
    assert got.keys() == want.keys()
    for key in got:
        assert got[key] == pytest.approx(want[key], rel=1e-9, abs=1e-12)
    wins = list(iter_windows(exported, 40, 10))
    assert wins and all(extract_window(w, cfg) for w in wins)
    holds = pair_events(exported, cfg)
    assert all(h.flag is HoldFlag.OK for h in holds)


def test_classes_for_russian_layout():
    # буквы ЙЦУКЕН -> зоны по физической позиции; "?/" (VK_OEM_2) -> OTHER
    assert classify_vk(KEYS["ф"][0]) is KeyClass.LEFT_HOME
    assert classify_vk(KEYS["о"][0]) is KeyClass.RIGHT_HOME
    zones = {
        "х": KeyClass.RIGHT_TOP, "ъ": KeyClass.RIGHT_TOP,
        "ж": KeyClass.RIGHT_HOME, "э": KeyClass.RIGHT_HOME,
        "б": KeyClass.RIGHT_BOTTOM, "ю": KeyClass.RIGHT_BOTTOM,
    }
    for ch, zone in zones.items():
        assert classify_vk(KEYS[ch][0]) is zone
    assert classify_vk(0xC0) is KeyClass.LEFT_TOP      # ё
    assert classify_vk(0xBF) is KeyClass.OTHER         # "/?"
    assert classify_vk(0x10) is KeyClass.MODIFIER and classify_vk(0xA0) is KeyClass.MODIFIER
    assert classify_vk(KEYS["5"][0]) is KeyClass.DIGIT


def test_autorepeat_kept_or_dropped():
    evs = autorepeat(0x08, 0x0E, 1_000_000, repeats=5)
    kept = to_keyevents(entry_from(evs), True, 10.0)
    dropped = to_keyevents(entry_from(evs), False, 10.0)
    assert sum(e.is_down for e in kept) == 6 and sum(e.is_down for e in dropped) == 1
    flags = [h.flag for h in pair_events(kept, FeatureConfig())]
    assert HoldFlag.LOST_RELEASE in flags            # как у хука станции: повторы помечаются
    assert [h.flag for h in pair_events(dropped, FeatureConfig())] == [HoldFlag.OK]


def test_segments_separated_by_gap():
    a = raw_text_events("абв")
    b = [RawKeyEvent(e.is_down, e.vk, e.scan, e.extended, e.repeat, e.t_ticks - 900_000)
         for e in raw_text_events("где") if isinstance(e, RawKeyEvent)]  # «после перезагрузки»
    entry = entry_from(a)
    entry["chunks"].append({"seg": 1, "freq": FREQ, "items": [encode_item(i) for i in b]})
    ev = to_keyevents(entry, True, 10.0)
    downs = [e for e in ev if e.is_down]
    gaps = [y.t - x.t for x, y in zip(downs, downs[1:])]
    assert max(gaps) > 10.0 and ev == sorted(ev, key=lambda e: e.t)


def test_export_a_csv_roundtrip(tmp_path):
    ev = to_keyevents(entry_from(raw_text_events("Пчелиные соты")), True, 10.0)
    from keycollect.lab.export_keyauth import write_keyevents
    write_keyevents(tmp_path / "a.csv", ev)
    back = load_keyevents(tmp_path / "a.csv")
    assert [(e.key_class, e.is_down, e.injected) for e in back] == \
        [(e.key_class, e.is_down, False) for e in ev]
    head = (tmp_path / "a.csv").read_text().splitlines()[0]
    assert head == "key_class,is_down,t,injected"
    (tmp_path / "b.csv").write_text("key_class,is_down,t,injected\n99,1,0.1,0\n")
    with pytest.raises(ValueError):
        load_keyevents(tmp_path / "b.csv")


def test_keymap_vocabulary():
    for scan in range(0, 0x60):
        for ext in (False, True):
            assert scan_to_keyrecs_code(scan, ext) in KEYRECS_CODES
    assert scan_to_keyrecs_code(0x27, False) == "Semicolon"          # «ж»
    assert scan_to_keyrecs_code(0x2A, False) == scan_to_keyrecs_code(0x36, False) == "Shift"
    assert scan_to_keyrecs_code(0x1D, True) == "Control"
    assert scan_to_keyrecs_code(0x4B, True) == "ArrowLeft" and scan_to_keyrecs_code(0x4B, False) == "Digit4"
    assert scan_to_keyrecs_code(0x1C, True) == "Enter" and scan_to_keyrecs_code(0x3B, False) == "Other"
    assert vk_to_keyrecs_code(0xBA) == "Semicolon" and vk_to_keyrecs_code(0x70) == "Other"


def test_keystroke_rows_format():
    evs = raw_text_events("Жук, бег.")
    evs += autorepeat(0x08, 0x0E, 50_000_000, repeats=2)
    rows, orphans = keystroke_rows("P01", entry_from(evs), 3000, 10.0)
    assert orphans == 0
    assert set(KEYRECS_COLUMNS) <= set(rows[0])
    by_press = sorted(rows, key=lambda r: r["press_seq"])
    assert by_press[0]["t_down_ms"] == 0
    assert [r["code"] for r in by_press[:3]] == ["Shift", "Semicolon", "KeyE"]   # Shift+Ж, у
    assert by_press[1]["key"] == "Ж" and by_press[0]["key"] == "Shift"
    space = [r for r in rows if r["code"] == "Space"]
    assert space and space[0]["key"] == "Space"
    comma = [r for r in rows if r["key"] == ","][0]
    assert comma["code"] == "Slash"                      # «,» и «.» в ЙЦУКЕН — клавиша «/» US
    # Shift нажат раньше буквы, отпущен позже: порядок по отпусканию отличается
    assert by_press[0]["seq"] > by_press[1]["seq"]
    reps = [r for r in rows if r["repeat"] == 1]
    assert len(reps) == 2 and all(r["hold_valid"] == 0 and r["t_up_ms"] == "" for r in reps)
    bs = [r for r in rows if r["code"] == "Backspace" and r["repeat"] == 0][0]
    assert bs["hold_valid"] == 1 and bs["hold_ms"] == 566   # само удержание достоверно
    ok = [r for r in rows if r["repeat"] == 0]
    assert all(r["hold_valid"] == 1 and r["hold_ms"] == r["t_up_ms"] - r["t_down_ms"] for r in ok)
    assert sorted(r["seq"] for r in rows) == list(range(len(rows)))


def test_hold_validity_rules():
    evs = [RawKeyEvent(True, 0x41, 0x1E, False, False, 0),
           RawKeyEvent(False, 0x41, 0x1E, False, False, 4 * FREQ),        # 4 с — потерянное
           RawKeyEvent(True, 0x42, 0x30, False, False, 5 * FREQ),           # без отпускания
           RawKeyEvent(False, 0x43, 0x2E, False, False, 6 * FREQ)]          # без нажатия
    rows, orphans = keystroke_rows("P01", entry_from(evs), 3000, 10.0)
    assert orphans == 1 and [r["hold_valid"] for r in rows] == [0, 0]
    assert rows[1]["t_up_ms"] == ""


def test_tk_capture_uses_vk():
    evs = [RawKeyEvent(True, 0xBA, 0, False, False, 0),
           RawKeyEvent(False, 0xBA, 0, False, False, FREQ // 10)]
    rows, _ = keystroke_rows("P01", entry_from(evs, capture="tk"), 3000, 10.0)
    assert rows[0]["code"] == "Semicolon" and rows[0]["hold_valid"] == 1


@pytest.fixture
def filled_lab(tmp_path, lab_keys, lab_cfg, flow):
    lab = LabStore(tmp_path / "lab", lab_keys, lab_cfg)
    code = lab.new_participant()
    lab.mark_consent(code.split("-")[0])
    flow.startup()
    flow.register(code, True, "laptop")
    lab.import_package(run_session(flow, 1), dt.date(2026, 10, 13))
    return lab


def test_export_files(filled_lab, tmp_path):
    n = export_keyauth(filled_lab, tmp_path / "a", True, 10.0)
    assert n == 2
    tasks = list(csv.DictReader(open(tmp_path / "a" / "tasks.csv", encoding="utf-8")))
    assert {t["task"] for t in tasks} == {"C1", "R1"} and tasks[0]["capture_method"] == "fake"
    ev = load_keyevents(tmp_path / "a" / "P01_s1_C1.csv")
    assert len(ev) > 100
    text_a = (tmp_path / "a" / "P01_s1_C1.csv").read_text(encoding="utf-8")
    assert "Облака" not in text_a                          # в (а) нет текста

    out = tmp_path / "own_keystrokes.csv.gz.kce"
    s = export_keyrecs(filled_lab, out, 3000, 10.0)
    assert s["tasks"] == 2 and s["rows"] > 100
    raw = out.read_bytes()
    with pytest.raises(OSError):
        gzip.decompress(raw)                              # зашифровано
    data = read_encrypted_export(out, filled_lab.keys)
    rows = list(csv.DictReader(io.StringIO(gzip.decompress(data).decode("utf-8"))))
    assert list(rows[0])[:10] == KEYRECS_PREPROCESS_ORDER and list(rows[0]) == COLUMNS
    assert {r["kind"] for r in rows} == {"copy", "retell"}
    tampered = bytearray(raw)
    tampered[-1] ^= 1
    out.write_bytes(bytes(tampered))
    with pytest.raises(IntegrityError):
        read_encrypted_export(out, filled_lab.keys)
    plain = tmp_path / "own.csv.gz"
    export_keyrecs(filled_lab, plain, 3000, 10.0, plaintext=True)
    assert gzip.decompress(plain.read_bytes()) == gzip.decompress(build_csv_gz(filled_lab, 3000, 10.0)[0])


def test_check_counts_autorepeat_not_lost_release():
    """Автоповтор в записи — повтор, а не потерянное отпускание (находка 13.12.2026)."""
    from keycollect.events import RawKeyEvent, encode_item
    from keycollect.lab.check import check_task

    freq = 10_000_000
    evs, t = [], 0
    for _ in range(2):                                   # два обычных нажатия
        for is_down in (True, False):
            evs.append(RawKeyEvent(is_down, 0x41, 0x1E, False, False, t))
            t += 60_000
    evs.append(RawKeyEvent(True, 0x20, 0x39, False, False, t))   # удержание пробела
    for _ in range(20):
        t += 33_000
        evs.append(RawKeyEvent(True, 0x20, 0x39, False, True, t))
    t += 1_000
    evs.append(RawKeyEvent(False, 0x20, 0x39, False, False, t))
    entry = {"header": {"session": 1, "task": "C1"}, "complete": True,
             "chunks": [{"seg": 0, "freq": freq, "items": [encode_item(e) for e in evs]}]}
    c = check_task("P01", entry, True, 10.0)
    assert c.repeats == 20 and c.presses == 23            # 3 нажатия + 20 повторов
    assert c.lost_release_share == 0.0                    # настоящих потерь нет
    assert c.autorepeat_share == pytest.approx(20 / 23)


def test_check_export(filled_lab):
    res = check_store(filled_lab, True, 10.0)
    assert {c.task for c in res} == {"C1", "R1"}
    c1 = [c for c in res if c.task == "C1"][0]
    assert c1.presses > 100 and c1.windows > 0 and c1.lost_release_share == 0
    assert 0 < c1.other_share < 0.3
