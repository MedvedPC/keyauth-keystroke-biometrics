"""Исходящая очередь журнала аудита станции (передача на сервер).

AuditOutbox — реализация AuditLog: каждое событие записывается в локальный
журнал (если задан) и в очередь, хранящуюся в зашифрованном кэше станции
(AES-256-GCM). Событию присваивается порядковый номер станции seq; сервер
по нему отбрасывает повторы и видит пропуски. После подтверждения сервером
события до номера seq включительно удаляются из очереди.

Размер очереди ограничен (outbox_max_events, конфигурация станции): при
длительной недоступности сервера вытесняются старейшие события. В очереди
держится одно событие OUTBOX_OVERFLOW, которое само не вытесняется; в его поле
dropped — общее число вытесненных событий, обновляемое при каждом вытеснении.
После передачи на сервер при следующем переполнении ставится новое такое
событие. Поля событий проверены AuditEvent (без кодов клавиш и текста).
"""
from __future__ import annotations

from typing import Optional

from ..crypto.errors import CryptoError
from .audit import AuditEvent, AuditKind, AuditLog
from .cache import StationCache

OUTBOX_RECORD = "audit_outbox"


_OVERFLOW = AuditKind.OUTBOX_OVERFLOW.value


def _empty_state() -> dict:
    return {"next_seq": 1, "events": [], "dropped": 0}


def event_to_json(seq: int, event: AuditEvent) -> dict:
    return {"seq": seq, "kind": event.kind.value, "at": float(event.at),
            "fields": dict(event.fields)}


class AuditOutbox(AuditLog):
    def __init__(self, cache: StationCache, max_events: int,
                 local: Optional[AuditLog] = None) -> None:
        if max_events < 10:
            raise ValueError("max_events: ожидается >= 10")
        self._cache = cache
        self._max = max_events
        self._local = local
        # Сначала пустое состояние: событие о повреждении, которое кэш
        # зарегистрирует при загрузке, попадёт в новую очередь.
        self._state = _empty_state()
        try:
            loaded = cache.load_data(OUTBOX_RECORD)
        except CryptoError:
            loaded = None
        if self._valid_state(loaded):
            self._state = loaded

    @staticmethod
    def _valid_state(data: object) -> bool:
        return (isinstance(data, dict) and isinstance(data.get("next_seq"), int)
                and isinstance(data.get("events"), list)
                and isinstance(data.get("dropped"), int))

    def record(self, event: AuditEvent) -> None:
        if self._local is not None:
            self._local.record(event)
        self._append(event)
        events = self._state["events"]
        if len(events) > self._max:
            marker = next((e for e in events if e["kind"] == _OVERFLOW), None)
            if marker is None:
                self._append(AuditEvent(AuditKind.OUTBOX_OVERFLOW, fields={"dropped": 0}))
                marker = events[-1]
            while len(events) > self._max:
                victim = next(i for i, e in enumerate(events) if e["kind"] != _OVERFLOW)
                del events[victim]
                self._state["dropped"] += 1
            marker["fields"]["dropped"] = self._state["dropped"]
        self._persist()

    def _append(self, event: AuditEvent) -> None:
        seq = self._state["next_seq"]
        self._state["next_seq"] = seq + 1
        self._state["events"].append(event_to_json(seq, event))

    def _persist(self) -> None:
        self._cache.save_data(OUTBOX_RECORD, self._state)

    def pending(self, limit: int) -> list[dict]:
        """Первые limit неподтверждённых событий в порядке номеров."""
        return [dict(e) for e in self._state["events"][:max(0, limit)]]

    def ack(self, up_to_seq: int) -> None:
        """Сервер подтвердил приём событий с номерами <= up_to_seq."""
        before = len(self._state["events"])
        self._state["events"] = [e for e in self._state["events"] if e["seq"] > up_to_seq]
        if len(self._state["events"]) != before:
            self._persist()

    @property
    def size(self) -> int:
        return len(self._state["events"])

    @property
    def dropped(self) -> int:
        return self._state["dropped"]
