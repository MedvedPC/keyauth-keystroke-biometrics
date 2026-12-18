"""Цикл службы станции: запуск, синхронизация, журнал и адаптация.

Платформонезависимая часть цикла, которую вызывает служба Windows:
- старт: SyncManager.startup(), при NORMAL создаётся StationService;
- периодический tick: обновление политики/шаблонов, отправка очереди аудита,
  отправка пакетов адаптации;
- завершение сеанса: end_session(), затем отправка адаптации и журнала.

Обновление шаблона или политики пересоздаёт координатор из кэша; накопленная
уверенность и период обучения при этом сбрасываются, что безопаснее, чем
продолжать работу по устаревшему шаблону.
"""
from __future__ import annotations

from typing import Callable, Optional

from .audit import AuditLog
from .outbox import AuditOutbox
from .station import StationService
from .sync import StartupMode, StartupResult, SyncManager


class ServiceRuntime:
    def __init__(self, sync: SyncManager, outbox: AuditOutbox,
                 station_factory: Callable[[], StationService],
                 audit: Optional[AuditLog] = None) -> None:
        self._sync = sync
        self._outbox = outbox
        self._factory = station_factory
        self._audit = audit
        self.station: Optional[StationService] = None
        self.mode: Optional[StartupMode] = None
        self.reloads = 0

    def start(self) -> StartupResult:
        result = self._sync.startup()
        self.mode = result.mode
        if result.mode is StartupMode.NORMAL:
            self.station = self._factory()
        return result

    def tick(self) -> bool:
        """Один период фоновой работы. True — координатор пересоздан."""
        if self.mode is not StartupMode.NORMAL or self.station is None:
            return False
        changed = self._sync.refresh()
        if changed:
            self.station = self._factory()
            self.reloads += 1
        self._sync.flush_outbox(self._outbox)
        self._sync.send_adaptation(self.station.adaptation)
        return changed

    def on_agent_frames(self, frames) -> None:
        if self.station is not None:
            self.station.on_agent_frames(frames)

    def end_session(self) -> None:
        if self.station is None:
            return
        self.station.end_session()
        self._sync.send_adaptation(self.station.adaptation)
        self._sync.flush_outbox(self._outbox)

    def on_session_logon(self, session_id: int) -> None:
        if self.station is not None:
            handler = getattr(self.station, "on_session_logon", None)
            if handler is not None:
                handler(int(session_id))

    def on_agent_exit(self) -> None:
        if self.station is not None:
            self.station.on_agent_exit()

    def on_desktop_left(self) -> None:
        if self.station is not None:
            self.station.on_desktop_left()
