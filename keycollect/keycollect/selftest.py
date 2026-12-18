"""Самопроверка захвата на целевой ОС: `python -m keycollect selftest`.

Открывает окно с полем ввода; проверяющий набирает фразу. Сравнивается
число событий, полученных подклассированием окна, с числом событий Tk;
проверяются скан-коды, автоповтор (удержание клавиши), раскладка и
точность отметок времени. Результат — только агрегаты (без набранного
текста и кодов клавиш).
"""
from __future__ import annotations

from dataclasses import dataclass

TIMER_STEP_S = 0.015625    # шаг системного таймера Windows по умолчанию


@dataclass
class IntervalReport:
    count: int
    distinct_ms: int
    quantized_share: float   # доля интервалов, кратных шагу системного таймера (±0,5 мс)
    min_positive_ms: float

    @property
    def fine_resolution(self) -> bool:
        """Отметки не привязаны к шагу ≈15,6 мс."""
        return self.count >= 10 and self.quantized_share < 0.5


def analyze_intervals(ticks: list[int], freq: int) -> IntervalReport:
    """Анализ интервалов между отметками: есть ли квантование шагом таймера."""
    deltas = [(b - a) / freq for a, b in zip(ticks, ticks[1:]) if b > a]
    if not deltas:
        return IntervalReport(0, 0, 0.0, 0.0)
    quant = 0
    for d in deltas:
        k = round(d / TIMER_STEP_S)
        if k >= 1 and abs(d - k * TIMER_STEP_S) <= 0.0005:
            quant += 1
    return IntervalReport(
        count=len(deltas),
        distinct_ms=len({round(d * 1000) for d in deltas}),
        quantized_share=quant / len(deltas),
        min_positive_ms=min(deltas) * 1000,
    )


def run_selftest_window(cfg) -> None:  # pragma: no cover - интерактивно, только Windows
    """Окно самопроверки (Windows)."""
    import os
    import sys
    import tkinter as tk
    from tkinter import ttk

    from .events import RawKeyEvent
    from .platform_.select import make_platform

    platform = make_platform(cfg)
    root = tk.Tk()
    root.title("keycollect — самопроверка захвата")
    ttk.Label(root, text="Наберите в поле любую фразу (20–30 символов), затем подержите "
                         "клавишу пробела 2 секунды и нажмите «Проверить».",
              wraplength=640, justify="left").pack(padx=12, pady=8, anchor="w")
    txt = tk.Text(root, height=6, width=80)
    txt.pack(padx=12, pady=6)
    txt.focus_set()
    downs: list[int] = []
    stats = {"events": 0, "scan_nonzero": 0, "repeat": 0, "tk_press": 0}

    def on_event(ev) -> None:
        if isinstance(ev, RawKeyEvent):
            stats["events"] += 1
            stats["scan_nonzero"] += int(ev.scan != 0)
            if ev.is_down:
                if ev.repeat:
                    stats["repeat"] += 1
                else:
                    downs.append(ev.t_ticks)

    src = platform.make_key_source()
    src.attach(txt, on_event)
    txt.bind("<KeyPress>", lambda _e: stats.__setitem__("tk_press", stats["tk_press"] + 1),
              add="+")
    out = tk.Text(root, height=12, width=80)
    out.pack(padx=12, pady=6)

    def check() -> None:
        rep = analyze_intervals(downs, platform.clock.frequency())
        layout_line = (f"Раскладка (язык): {platform.layout.current_lang_id()!r}; "
                       + f"требуется 0x{cfg.required_layout_lang:04X}")
        interval_line = (f"Интервалов: {rep.count}; различных значений, мс: {rep.distinct_ms}; "
                         + f"доля кратных 15,6 мс: {rep.quantized_share:.0%}")
        lines = [
            f"ОС: {sys.platform}; способ захвата: {src.method}",
            f"Частота QPC: {platform.clock.frequency()} Гц",
            layout_line,
            f"Событий окна: {stats['events']}; нажатий по данным Tk: {stats['tk_press']}",
            f"Событий со скан-кодом: {stats['scan_nonzero']}",
            f"Нажатий автоповтора: {stats['repeat']}",
            interval_line,
            "",
            "ИТОГ: " + ("захват работает" if stats["events"] > 0 and rep.fine_resolution
                        and stats["scan_nonzero"] > 0 else
                        "захват НЕ прошёл проверку — см. README (capture_method)"),
        ]
        out.delete("1.0", "end")
        out.insert("1.0", "\n".join(lines))
        report_path = os.environ.get("KEYCOLLECT_SELFTEST_REPORT")
        if report_path:
            from pathlib import Path as _Path
            try:
                _Path(report_path).write_text("\n".join(lines) + "\n", encoding="utf-8")
            except OSError:
                pass

    ttk.Button(root, text="Проверить", command=check).pack(pady=6)
    root.protocol("WM_DELETE_WINDOW", lambda: (src.detach(), root.destroy()))
    root.mainloop()
