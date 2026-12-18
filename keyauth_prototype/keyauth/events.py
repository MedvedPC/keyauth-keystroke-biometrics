"""Событие клавиатуры и кольцевой буфер.

KeyEvent намеренно не содержит кода клавиши: отображение в класс выполняется
раньше, в обработчике хука (слой приватности 1). Поле injected соответствует
флагу LLKHF_INJECTED и используется детектором повтора.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from .keyclasses import KeyClass


@dataclass(frozen=True, slots=True)
class KeyEvent:
    key_class: KeyClass
    is_down: bool
    t: float                 # секунды; на станции — из QueryPerformanceCounter
    injected: bool = False   # LLKHF_INJECTED — признак программного ввода


class RingBuffer:
    """Кольцевой буфер фиксированной ёмкости.

    Обработчик хука только пишет сюда. Переполнение фиксируется флагом
    ``overflowed`` (на станции это инцидент безопасности).
    """

    def __init__(self, capacity: int) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        self._buf: deque[KeyEvent] = deque(maxlen=capacity)
        self._capacity = capacity
        self.overflowed = False

    def push(self, ev: KeyEvent) -> None:
        if len(self._buf) == self._capacity:
            self.overflowed = True      # deque вытеснит самый старый элемент
        self._buf.append(ev)

    def drain(self) -> list[KeyEvent]:
        items = list(self._buf)
        self._buf.clear()
        return items

    def __len__(self) -> int:
        return len(self._buf)
