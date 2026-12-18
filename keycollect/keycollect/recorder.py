"""Буфер записи задания: события окна и отметки -> шифрованные блоки файла.

Все вызовы — из потока интерфейса (оконная процедура и обработчики Tk
работают в одном потоке), поэтому блокировки не нужны. Блок сбрасывается на
диск по таймеру (flush_interval_s) или при накоплении flush_max_events
элементов. При превышении max_events_per_task запись событий клавиатуры
прекращается (отметка LIMIT), отметки задания продолжают записываться.
"""
from __future__ import annotations

from .config import CollectConfig
from .events import CharEvent, Item, Mark, Marker, RawKeyEvent
from .records import RecordWriter


class Recorder:
    """Накопление и сброс элементов записи одного задания."""

    def __init__(self, writer: RecordWriter, cfg: CollectConfig, freq: int,
                 segment: int = 0, events_so_far: int = 0) -> None:
        self._writer = writer
        self._cfg = cfg
        self._freq = freq
        self.segment = segment
        self._buf: list[Item] = []
        self.key_events = events_so_far
        self.limit_reached = False

    def add_key(self, ev: RawKeyEvent | CharEvent) -> None:
        """Событие клавиатуры окна (с учётом лимита событий задания)."""
        if self._writer.closed or self.limit_reached:
            return
        if self.key_events >= self._cfg.max_events_per_task:
            self.limit_reached = True
            self._buf.append(Marker(Mark.LIMIT, ev.t_ticks))
            return
        self.key_events += 1
        self._buf.append(ev)
        if len(self._buf) >= self._cfg.flush_max_events:
            self.flush()

    def add_marker(self, m: Marker) -> None:
        if self._writer.closed:
            return
        self._buf.append(m)

    def flush(self, final: bool = False) -> None:
        """Шифрует накопленное и дописывает блок; final закрывает запись."""
        if self._writer.closed:
            return
        if not self._buf and not final:
            return
        items, self._buf = self._buf, []
        self._writer.append(self.segment, self._freq, items, final=final)

    @property
    def closed(self) -> bool:
        return self._writer.closed
