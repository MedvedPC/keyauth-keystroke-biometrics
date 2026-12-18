"""Нарезка потока событий на скользящие окна по числу нажатий.

Служба получает события от канала по мере поступления. WindowSlicer копит их
и отдаёт готовые окна так же, как features.continuous.iter_windows на полном
потоке: окно включает хвост до следующего нажатия, чтобы захватить отпускание
последней клавиши. Память ограничена: события левее начала следующего окна
больше не нужны и отбрасываются.
"""
from __future__ import annotations

from ..events import KeyEvent


class WindowSlicer:
    def __init__(self, size: int, step: int, max_buffer: int = 100_000) -> None:
        if size <= 0 or step <= 0:
            raise ValueError("size и step должны быть положительными")
        self._size = size
        self._step = step
        self._max_buffer = max_buffer
        self._events: list[KeyEvent] = []
        self._downs: list[int] = []   # индексы нажатий в self._events
        self._next = 0                # индекс начала следующего окна среди self._downs

    def clear(self) -> None:
        """Сброс накопленных событий (после повторной проверки и разблокировки)."""
        self._events.clear()
        self._downs.clear()
        self._next = 0

    def add(self, events: list[KeyEvent]) -> None:
        base = len(self._events)
        self._events.extend(events)
        for i, e in enumerate(events):
            if e.is_down:
                self._downs.append(base + i)
        if len(self._events) > self._max_buffer:
            self._compact(force=True)

    def pop(self) -> list[list[KeyEvent]]:
        """Окна, ставшие полными с прошлого вызова.

        Эмитятся только окна, за которыми уже есть следующее нажатие: его
        индекс задаёт конец окна и гарантирует, что отпускание последней
        клавиши окна попало внутрь. Окно без следующего нажатия (хвост потока)
        отдаётся только flush().
        """
        out: list[list[KeyEvent]] = []
        while self._next + self._size < len(self._downs):
            i0 = self._downs[self._next]
            end = self._downs[self._next + self._size]
            out.append(self._events[i0:end])
            self._next += self._step
        self._compact()
        return out

    def flush(self) -> list[list[KeyEvent]]:
        """Остаток окон в конце потока (как iter_windows на полном потоке).

        В непрерывном режиме поток бесконечен, flush не вызывается; метод нужен
        для обработки завершённого набора (например, окон периода обучения).
        """
        out: list[list[KeyEvent]] = []
        n = len(self._downs)
        while self._next + self._size <= n:
            i0 = self._downs[self._next]
            end = self._downs[self._next + self._size] if self._next + self._size < n else len(self._events)
            out.append(self._events[i0:end])
            self._next += self._step
        self._compact()
        return out

    def _compact(self, force: bool = False) -> None:
        if self._next == 0:
            if force:
                self._next = 0
            return
        cut_down = min(self._next, len(self._downs) - 1) if self._downs else 0
        cut = self._downs[cut_down] if cut_down < len(self._downs) else len(self._events)
        if cut == 0:
            return
        self._events = self._events[cut:]
        self._downs = [d - cut for d in self._downs if d >= cut]
        self._next = max(0, self._next - cut_down)
