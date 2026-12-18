"""Экспорт (а): последовательности KeyEvent в формате прототипа keyauth 0.5.0.

Для каждого задания — CSV со столбцами key_class, is_down, t, injected:
класс клавиши — keyauth.keyclasses.classify_vk(виртуальный код), t — секунды
от начала задания, injected = 0 (ввод из окна программы, а не из хука). Кодов
клавиш и текста в файле нет. Сводка заданий — tasks.csv.

Виртуальные коды окна отличаются от кодов хука WH_KEYBOARD_LL для
модификаторов: окно получает обобщённые VK_SHIFT/VK_CONTROL/VK_MENU, хук —
левый/правый вариант; classify_vk относит те и другие к MODIFIER, поэтому
классы совпадают. Автоповтор по умолчанию сохраняется (keep_autorepeat):
хук станции тоже видит повторные нажатия, их помечает
keyauth.features.common.pair_events.

Для скриптов экспериментов: load_keyevents(path) -> list[KeyEvent].
"""
from __future__ import annotations

import csv
from pathlib import Path

from keyauth.events import KeyEvent
from keyauth.keyclasses import KeyClass, classify_vk

from ..events import RawKeyEvent
from .timeline import timeline

COLUMNS = ["key_class", "is_down", "t", "injected"]
TASK_COLUMNS = ["participant", "session", "task", "kind", "role", "file", "events",
                "presses", "duration_s", "segments", "complete", "capture_method",
                "keyboard"]


def to_keyevents(entry: dict, keep_autorepeat: bool, resume_gap_s: float) -> list[KeyEvent]:
    """События клавиатуры задания в виде keyauth.events.KeyEvent (по времени)."""
    out = []
    for t, _seg, it in timeline(entry, resume_gap_s):
        if not isinstance(it, RawKeyEvent):
            continue
        if it.repeat and not keep_autorepeat:
            continue
        out.append(KeyEvent(key_class=classify_vk(it.vk), is_down=it.is_down, t=t,
                            injected=False))
    out.sort(key=lambda e: e.t)
    return out


def write_keyevents(path: str | Path, events: list[KeyEvent]) -> None:
    """Пишет события в CSV формата (а)."""
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(COLUMNS)
        for e in events:
            w.writerow([int(e.key_class), int(e.is_down), f"{e.t:.7f}", int(e.injected)])


def load_keyevents(path: str | Path) -> list[KeyEvent]:
    """Читает CSV формата (а) в список keyauth.events.KeyEvent с проверкой значений."""
    out = []
    with open(path, newline="", encoding="utf-8") as fh:
        r = csv.reader(fh)
        if next(r, None) != COLUMNS:
            raise ValueError("экспорт (а): неверный заголовок")
        for row in r:
            if len(row) != 4 or row[1] not in ("0", "1") or row[3] not in ("0", "1"):
                raise ValueError("экспорт (а): неверная строка")
            out.append(KeyEvent(KeyClass(int(row[0])), row[1] == "1", float(row[2]),
                                row[3] == "1"))
    return out


def export_keyauth(store, out_dir: str | Path, keep_autorepeat: bool,
                   resume_gap_s: float) -> int:
    """Экспортирует все задания хранилища; возвращает число файлов заданий."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for pid, pinfo, entry in store.iter_tasks():
        h = entry["header"]
        events = to_keyevents(entry, keep_autorepeat, resume_gap_s)
        name = f"{pid}_s{h['session']}_{h['task']}.csv"
        write_keyevents(out / name, events)
        segs = {c["seg"] for c in entry["chunks"]}
        rows.append([pid, h["session"], h["task"], h["kind"], h["role"], name, len(events),
                     sum(1 for e in events if e.is_down),
                     f"{(events[-1].t - events[0].t) if events else 0.0:.3f}", len(segs),
                     int(entry["complete"]), h["capture_method"], pinfo.get("keyboard") or ""])
    with open(out / "tasks.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(TASK_COLUMNS)
        w.writerows(rows)
    return len(rows)
