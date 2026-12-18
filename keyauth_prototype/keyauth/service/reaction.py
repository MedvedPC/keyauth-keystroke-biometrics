"""Цепочка реакции на отказ.

Выполняет платформенные действия через SessionController и фиксирует их в
журнале аудита. Последовательность (project_context, «Проверка и реакция на
отказ»):
- вход не пройден -> завершение сеанса;
- непрерывный режим: падение уверенности ниже порога -> блокировка станции
  (переключение на экран проверки) -> повторная проверка -> при непрохождении
  завершение сеанса;
- завершение агента в любой момент -> завершение сеанса;
- аварийное завершение процесса экрана проверки -> запасной путь
  (LockWorkStation);
- отсутствие на рабочем столе проверки дольше тайм-аута (в т.ч. на
  защищённом столе Winlogon после Ctrl+Alt+Del) -> завершение сеанса
  (on_desktop_timeout, вариант 1).
Решения принимают модули входа и непрерывного контроля; здесь — только
исполнение действий.
"""
from __future__ import annotations

from ..platform_.interface import SessionController
from .audit import AuditKind, AuditLog


class Reactor:
    def __init__(self, session: SessionController, audit: AuditLog) -> None:
        self._session = session
        self._audit = audit
        # Сеанс уже завершён этим реактором в рамках текущей блокировки:
        # после тайм-аута или logoff запасной путь не повторяется.
        self._ended = False

    def lock_station(self) -> None:
        """Блокировка: экран проверки на отдельном рабочем столе и повторная
        проверка.

        Сеанс контроллера в сеансе пользователя показывает экран и возвращает
        True при успешной повторной проверке, False — при отказе; при отказе
        сеанс завершается. Если экран не удалось показать (исключение),
        выполняется запасной путь: блокировка станции штатной функцией и
        завершение сеанса.
        """
        self._ended = False
        self._audit.emit(AuditKind.STATION_LOCKED)
        try:
            passed = self._session.switch_to_verification_desktop()
        except Exception:  # noqa: BLE001 — запасной путь реакции
            if self._ended:
                return          # сеанс уже завершён (тайм-аут/отказ), повтор не нужен
            try:
                self._session.lock_workstation()
            except Exception:  # noqa: BLE001 — завершение сеанса всё равно
                pass
            self.logoff("reverify_failed")
            return
        if passed is False:
            self.logoff("reverify_failed")

    def logoff(self, reason: str) -> None:
        self._ended = True
        self._audit.emit(AuditKind.SESSION_LOGOFF, reason=reason)
        self._session.logoff_session()

    def on_desktop_timeout(self) -> None:
        """Пользователь дольше тайм-аута вне стола проверки (в т.ч. на
        защищённом столе Winlogon после Ctrl+Alt+Del): событие аудита и
        завершение сеанса. Ошибка завершения (сеанс уже завершён) не
        прерывает цепочку — событие уже зафиксировано."""
        self._audit.emit(AuditKind.DESKTOP_LEFT, reason="timeout")
        try:
            self.logoff("desktop_left_timeout")
        except Exception:  # noqa: BLE001 — сеанс мог уже завершиться
            pass

    def fallback_lock(self) -> None:
        """Запасной путь при аварии процесса экрана проверки."""
        self._session.lock_workstation()

    def on_desktop_left(self) -> None:
        """Сторож: уход с рабочего стола проверки до прохождения проверки."""
        self._audit.emit(AuditKind.DESKTOP_LEFT)
        self._session.switch_to_verification_desktop()

    def on_agent_exit(self) -> None:
        self._audit.emit(AuditKind.AGENT_EXIT)
        self.logoff("agent_exit")
