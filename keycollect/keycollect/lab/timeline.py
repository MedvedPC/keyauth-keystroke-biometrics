"""Время событий задания в секундах (общая часть экспортов).

Отметки записи — тики QPC. Время t = (тики − тики начала сегмента) / частота
+ смещение сегмента. Сегмент — непрерывный отрезок записи; после продолжения
прерванного задания (возможно, после перезагрузки, когда счётчик QPC начат
заново) начинается новый сегмент, и он сдвигается на resume_gap_s после
конца предыдущего. resume_gap_s больше паузы max_interval_s = 2 с модуля
признаков, поэтому пары нажатий через границу сегментов в признаки не входят.
"""
from __future__ import annotations

from ..events import Item, decode_item


def timeline(entry: dict, resume_gap_s: float) -> list[tuple[float, int, Item]]:
    """Элементы задания: (время, с; номер сегмента; элемент) в порядке записи."""
    out: list[tuple[float, int, Item]] = []
    offset = 0.0
    cur_seg: int | None = None
    seg_t0 = 0
    last_t = 0.0
    for ch in entry["chunks"]:
        freq = ch["freq"]
        for raw in ch["items"]:
            it = decode_item(raw)
            if ch["seg"] != cur_seg:
                if cur_seg is not None:
                    offset = last_t + resume_gap_s
                cur_seg = ch["seg"]
                seg_t0 = it.t_ticks
            t = offset + (it.t_ticks - seg_t0) / freq
            last_t = max(last_t, t)
            out.append((t, ch["seg"], it))
    return out
