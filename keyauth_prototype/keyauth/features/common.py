"""Общая часть извлечения признаков: сопоставление down/up и обработка дефектов.

Обрабатываются автоповтор, потерянные отпускания и рассогласование порядка
нажатия/отпускания (в KeyRecs — около 3% нажатий). Сопоставление идёт по классам
по правилу FIFO, что корректно при повторах одной клавиши и при небольшом
наложении соседних клавиш (rollover).
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable

from ..config import FeatureConfig
from ..events import KeyEvent
from ..keyclasses import KeyClass


class HoldFlag(Enum):
    OK = "ok"
    AUTOREPEAT = "autorepeat"          # удержание <= порога (вероятно автоповтор)
    LOST_RELEASE = "lost_release"      # нет отпускания либо удержание > порога
    ORPHAN_RELEASE = "orphan_release"  # отпускание без предшествующего нажатия


@dataclass(frozen=True, slots=True)
class KeyHold:
    key_class: KeyClass
    t_down: float
    t_up: float | None
    flag: HoldFlag

    @property
    def hold(self) -> float | None:
        if self.t_up is None:
            return None
        return self.t_up - self.t_down

    @property
    def reliable(self) -> bool:
        return self.flag is HoldFlag.OK


def pair_events(events: Iterable[KeyEvent], cfg: FeatureConfig) -> list[KeyHold]:
    """Сопоставляет события в удержания и помечает дефекты.

    Возвращает список удержаний, упорядоченный по времени нажатия.
    """
    pending: dict[KeyClass, list[float]] = {}
    holds: list[KeyHold] = []

    for e in sorted(events, key=lambda ev: ev.t):
        if e.is_down:
            pending.setdefault(e.key_class, []).append(e.t)
            continue
        queue = pending.get(e.key_class)
        if queue:
            t_down = queue.pop(0)
            hold = e.t - t_down
            if hold <= cfg.autorepeat_hold_s:
                flag = HoldFlag.AUTOREPEAT
            elif hold > cfg.max_hold_s:
                flag = HoldFlag.LOST_RELEASE
            else:
                flag = HoldFlag.OK
            holds.append(KeyHold(e.key_class, t_down, e.t, flag))
        else:
            holds.append(KeyHold(e.key_class, e.t, None, HoldFlag.ORPHAN_RELEASE))

    # Нажатия, оставшиеся без отпускания, — потерянное отпускание.
    for kc, queue in pending.items():
        for t_down in queue:
            holds.append(KeyHold(kc, t_down, None, HoldFlag.LOST_RELEASE))

    holds.sort(key=lambda h: h.t_down)
    return holds
