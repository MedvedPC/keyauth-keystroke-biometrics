"""Экспорт (б): нажатия с кодами клавиш, сопоставимые с предобработанным KeyRecs.

Первые столбцы совпадают с keyrecs_keystrokes.csv.gz из keyrecs_preprocess.py:
    participant, session, seq, press_seq, key, code, t_down_ms, t_up_ms,
    hold_ms, hold_valid
поэтому один и тот же код экспериментов читает оба набора. Дополнительные
столбцы: task, kind, role, key_class (keyauth.classify_vk), repeat,
t_down_us, t_up_us, segment.

Смысл столбцов как в KeyRecs: одна строка — одно нажатие; seq — порядок по
отпусканию (как строки KeyRecs), press_seq — порядок по нажатию; времена — мс
от первого нажатия задания; code — физическая клавиша (keymap); key — набранный
символ (WM_CHAR) или имя клавиши без символа; hold_valid = 0 для удержания
<= 0 или > max_hold_ms, для автоповтора и для нажатия без отпускания.
Нажатие и отпускание сопоставляются по физической клавише (скан-код и
признак расширенной клавиши; без скан-кода — виртуальный код) по правилу FIFO.

Столбец key содержит набранный текст, поэтому по умолчанию файл шифруется
(AES-256-GCM, подключ export экспериментатора); скрипты экспериментов читают
его через read_encrypted_export. Открытый файл — только по явному флагу.
"""
from __future__ import annotations

import csv
import gzip
import io
from pathlib import Path

from keyauth.keyclasses import classify_vk

from ..crypto import aead_decrypt, aead_encrypt
from ..events import CharEvent, RawKeyEvent
from ..localstore import atomic_write
from .keymap import NAMED_KEY, OTHER, scan_to_keyrecs_code, vk_to_keyrecs_code
from .timeline import timeline

KEYRECS_COLUMNS = ["participant", "session", "seq", "press_seq", "key", "code",
                   "t_down_ms", "t_up_ms", "hold_ms", "hold_valid"]
EXTRA_COLUMNS = ["task", "kind", "role", "key_class", "repeat", "t_down_us", "t_up_us",
                 "segment"]
COLUMNS = KEYRECS_COLUMNS + EXTRA_COLUMNS
_AD = b"keycollect/lab/export/v1\x00"


def _key_name(ch: int | None, code: str) -> str:
    if ch is not None and ch >= 0x20 and ch != 0x7F:
        return "Space" if ch == 0x20 else chr(ch)
    return NAMED_KEY.get(code, code if code != OTHER else "Unidentified")


def keystroke_rows(pid: str, entry: dict, max_hold_ms: int,
                   resume_gap_s: float) -> tuple[list[dict], int]:
    """Строки нажатий одного задания и число отпусканий без нажатия."""
    h = entry["header"]
    use_scan = h["capture_method"] != "tk"
    rows: list[dict] = []
    pending: dict[tuple, list[dict]] = {}
    last_down: dict | None = None
    orphans = 0
    for t, seg, it in timeline(entry, resume_gap_s):
        if isinstance(it, CharEvent):
            if last_down is not None and last_down["_char"] is None:
                last_down["_char"] = it.codepoint
            continue
        if not isinstance(it, RawKeyEvent):
            continue
        ident = (it.scan, it.extended) if use_scan and it.scan else ("vk", it.vk)
        if it.is_down:
            code = scan_to_keyrecs_code(it.scan, it.extended) if use_scan and it.scan \
                else vk_to_keyrecs_code(it.vk)
            row = {"_t_down": t, "_t_up": None, "_char": None, "code": code,
                   "key_class": classify_vk(it.vk).name, "repeat": int(it.repeat),
                   "segment": seg}
            rows.append(row)
            last_down = row
            if not it.repeat:
                pending.setdefault(ident, []).append(row)
        else:
            queue = pending.get(ident)
            if queue:
                queue.pop(0)["_t_up"] = t
            else:
                orphans += 1
    if not rows:
        return [], orphans
    t0 = min(r["_t_down"] for r in rows)
    for r in rows:
        r["t_down_us"] = round((r["_t_down"] - t0) * 1e6)
        r["t_down_ms"] = round((r["_t_down"] - t0) * 1000)
        if r["_t_up"] is not None:
            r["t_up_us"] = round((r["_t_up"] - t0) * 1e6)
            r["t_up_ms"] = round((r["_t_up"] - t0) * 1000)
            r["hold_ms"] = r["t_up_ms"] - r["t_down_ms"]
        else:
            r["t_up_us"] = r["t_up_ms"] = r["hold_ms"] = ""
        valid = (not r["repeat"] and r["hold_ms"] != ""
                 and 0 < r["hold_ms"] <= max_hold_ms)
        r["hold_valid"] = int(valid)
        r["key"] = _key_name(r["_char"], r["code"])
    by_press = sorted(range(len(rows)), key=lambda i: rows[i]["_t_down"])
    for rank, i in enumerate(by_press):
        rows[i]["press_seq"] = rank
    by_release = sorted(range(len(rows)), key=lambda i: (
        rows[i]["_t_up"] if rows[i]["_t_up"] is not None else rows[i]["_t_down"]))
    out = []
    for rank, i in enumerate(by_release):
        r = rows[i]
        r["seq"] = rank
        out.append({**{k: r[k] for k in ("seq", "press_seq", "key", "code", "t_down_ms",
                                         "t_up_ms", "hold_ms", "hold_valid", "key_class",
                                         "repeat", "t_down_us", "t_up_us", "segment")},
                    "participant": pid, "session": h["session"], "task": h["task"],
                    "kind": h["kind"], "role": h["role"]})
    return out, orphans


def build_csv_gz(store, max_hold_ms: int, resume_gap_s: float) -> tuple[bytes, dict]:
    """CSV (gzip) всех заданий и сводка (число строк, отпусканий без нажатия)."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    w.writeheader()
    n_rows = n_orphans = n_tasks = 0
    for pid, _pinfo, entry in store.iter_tasks():
        rows, orphans = keystroke_rows(pid, entry, max_hold_ms, resume_gap_s)
        w.writerows(rows)
        n_rows += len(rows)
        n_orphans += orphans
        n_tasks += 1
    data = gzip.compress(buf.getvalue().encode("utf-8"), mtime=0)
    return data, {"tasks": n_tasks, "rows": n_rows, "orphan_releases": n_orphans}


def export_keyrecs(store, out_path: str | Path, max_hold_ms: int, resume_gap_s: float,
                   plaintext: bool = False) -> dict:
    """Пишет экспорт (б): зашифрованный (.csv.gz.kce) или открытый (.csv.gz)."""
    data, summary = build_csv_gz(store, max_hold_ms, resume_gap_s)
    out = Path(out_path)
    if plaintext:
        atomic_write(out, data)
    else:
        atomic_write(out, aead_encrypt(store.keys.subkey("export"), data, _AD))
    return summary


def read_encrypted_export(path: str | Path, keys) -> bytes:
    """Расшифровывает экспорт (б) в байты CSV.gz (для pandas.read_csv(io.BytesIO(...),
    compression="gzip"))."""
    p = Path(path)
    return aead_decrypt(keys.subkey("export"), p.read_bytes(), _AD)
