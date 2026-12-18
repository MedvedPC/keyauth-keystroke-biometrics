"""Синхронизация станции с сервером и правило доступности сервера.

Правило (решение от 19.09.2026): при исправном кэше доступность сервера на
проверку не влияет; при испорченном кэше — отказ от записи кэша, событие
аудита, запрос с сервера; если сервер при этом недоступен — закрытый отказ
(по умолчанию) или открытый (вход только по паролю), по параметру политики
fail_closed_on_corrupt_cache. Если испорчена или отсутствует сама политика,
параметр прочитать нельзя, и действует локальное значение
Config.fail_closed_without_policy (по умолчанию — закрытый отказ).

startup() решает, в каком режиме служба начинает работу: NORMAL — шаблон
входа и политика есть; NOT_ENROLLED — сервер подтвердил, что шаблона входа
нет (нужна регистрация); FAIL_OPEN / FAIL_CLOSED — см. выше.

refresh() выполняется периодически: получает с сервера политику и шаблоны
новее принятых. Каждое обновление проходит проверку подписи, привязки и
монотонности версии в кэше (защита от отката); отвергнутое обновление —
событие UPDATE_REJECTED. Недоступность сервера регистрируется один раз при
переходе в это состояние и на работу станции не влияет.

flush_outbox() и send_adaptation() передают серверу журнал аудита и пакеты
векторов для адаптации шаблона.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from ..config import Config
from ..crypto.errors import CryptoError
from ..model.policy import Policy
from .audit import AuditKind, AuditLog
from .cache import StationCache
from .outbox import AuditOutbox
from .training import AdaptationBuffer
from .transport import ServerRejected, ServerTransport, ServerUnavailable

MODES = ("login", "continuous")


class StartupMode(Enum):
    NORMAL = "normal"
    NOT_ENROLLED = "not_enrolled"
    FAIL_OPEN = "fail_open"
    FAIL_CLOSED = "fail_closed"


@dataclass(frozen=True)
class StartupResult:
    mode: StartupMode
    reason: str = ""
    policy: Optional[Policy] = None


class _Missing(Exception):
    """Записи нет ни в кэше, ни на сервере (сервер ответил 404)."""


class SyncManager:
    def __init__(self, cache: StationCache, transport: ServerTransport, audit: AuditLog,
                 sid: str, config: Config) -> None:
        self._cache = cache
        self._transport = transport
        self._audit = audit
        self._sid = sid
        self._config = config
        self.server_available = True

    # ------------------------------------------------------------------
    # Доступность сервера
    # ------------------------------------------------------------------
    def _unavailable(self, exc: ServerUnavailable) -> None:
        if self.server_available:
            self._audit.emit(AuditKind.SERVER_UNAVAILABLE, reason=str(exc)[:100])
        self.server_available = False

    def _available(self) -> None:
        self.server_available = True

    # ------------------------------------------------------------------
    # Запуск
    # ------------------------------------------------------------------
    def startup(self) -> StartupResult:
        """Загрузка кэша с восстановлением с сервера; решение о режиме работы."""
        policy, reason = self._ensure_policy()
        if policy is None:
            if self._config.fail_closed_without_policy:
                return self._decide(StartupMode.FAIL_CLOSED, reason, None)
            return self._decide(StartupMode.FAIL_OPEN, reason, None)

        for mode in MODES:
            try:
                self._ensure_template(mode)
            except _Missing:
                if mode == "login":
                    return StartupResult(StartupMode.NOT_ENROLLED, "no_login_template", policy)
                # шаблона непрерывного режима ещё нет — период обучения
            except ServerUnavailable:
                outcome = (StartupMode.FAIL_CLOSED if policy.fail_closed_on_corrupt_cache
                           else StartupMode.FAIL_OPEN)
                return self._decide(outcome, f"{mode}_template_unavailable", policy)
        return StartupResult(StartupMode.NORMAL, "", policy)

    def _decide(self, mode: StartupMode, reason: str,
                policy: Optional[Policy]) -> StartupResult:
        kind = AuditKind.FAIL_CLOSED if mode is StartupMode.FAIL_CLOSED else AuditKind.FAIL_OPEN
        self._audit.emit(kind, sid=self._sid, reason=reason)
        return StartupResult(mode, reason, policy)

    def _ensure_policy(self) -> tuple[Optional[Policy], str]:
        try:
            policy = self._cache.load_policy()
            reason = "policy_missing"
        except (CryptoError, ValueError):
            self._cache.discard_policy()
            policy, reason = None, "policy_corrupt"
        if policy is not None:
            return policy, ""
        try:
            blob = self._transport.get_policy(None)
        except ServerUnavailable as exc:
            self._unavailable(exc)
            return None, reason
        except ServerRejected:
            return None, reason
        self._available()
        if blob is None:
            return None, reason
        try:
            policy = self._cache.save_policy(blob)
        except (CryptoError, ValueError):
            self._audit.emit(AuditKind.UPDATE_REJECTED, item="policy")
            return None, reason
        self._audit.emit(AuditKind.POLICY_UPDATED, version=policy.version)
        return policy, ""

    def _ensure_template(self, mode: str) -> None:
        """Шаблон есть в кэше или получен с сервера.

        _Missing — сервер ответил, что шаблона нет; ServerUnavailable — кэш
        испорчен или пуст, а сервер недоступен (для шаблона непрерывного
        режима отсутствие при недоступном сервере — штатный период обучения).
        """
        try:
            if self._cache.load_template(mode) is not None:
                return
            corrupt = False
        except (CryptoError, ValueError):
            self._cache.discard_template(mode)
            corrupt = True
        try:
            blob = self._transport.get_template(self._sid, mode, None)
        except ServerUnavailable as exc:
            self._unavailable(exc)
            if mode == "continuous" and not corrupt:
                raise _Missing() from exc
            raise
        except ServerRejected as exc:
            if exc.status == 404:
                raise _Missing() from exc
            raise ServerUnavailable(f"шаблон {mode}: отказ сервера") from exc
        self._available()
        if blob is None:
            raise _Missing()
        try:
            template = self._cache.save_template(blob, mode)
        except (CryptoError, ValueError) as exc:
            self._audit.emit(AuditKind.UPDATE_REJECTED, item=f"template_{mode}")
            raise ServerUnavailable("получен непригодный шаблон") from exc
        self._audit.emit(AuditKind.TEMPLATE_UPDATED, sid=self._sid, mode=mode,
                         version=template.version)

    # ------------------------------------------------------------------
    # Фоновая синхронизация
    # ------------------------------------------------------------------
    def refresh(self) -> bool:
        """Получает обновления политики и шаблонов. True — что-то обновилось
        (службе нужно перечитать кэш). Не бросает исключений сети."""
        changed = False
        try:
            changed |= self._refresh_policy()
            for mode in MODES:
                changed |= self._refresh_template(mode)
        except ServerUnavailable as exc:
            self._unavailable(exc)
            return changed
        self._available()
        return changed

    def _current_version(self, loader) -> Optional[int]:
        try:
            item = loader()
        except (CryptoError, ValueError):
            return None
        return None if item is None else item.version

    def _refresh_policy(self) -> bool:
        have = self._current_version(self._cache.load_policy)
        try:
            blob = self._transport.get_policy(have)
        except ServerRejected:
            return False
        if blob is None:
            return False
        try:
            policy = self._cache.save_policy(blob)
        except (CryptoError, ValueError):
            self._audit.emit(AuditKind.UPDATE_REJECTED, item="policy")
            return False
        self._audit.emit(AuditKind.POLICY_UPDATED, version=policy.version)
        return True

    def _refresh_template(self, mode: str) -> bool:
        have = self._current_version(lambda: self._cache.load_template(mode))
        try:
            blob = self._transport.get_template(self._sid, mode, have)
        except ServerRejected:
            return False          # шаблона нет (период обучения) или нет прав
        if blob is None:
            return False
        try:
            template = self._cache.save_template(blob, mode)
        except (CryptoError, ValueError):
            self._audit.emit(AuditKind.UPDATE_REJECTED, item=f"template_{mode}")
            return False
        self._audit.emit(AuditKind.TEMPLATE_UPDATED, sid=self._sid, mode=mode,
                         version=template.version)
        return True

    def flush_outbox(self, outbox: AuditOutbox) -> int:
        """Передаёт очередь событий аудита пакетами; возвращает число отправленных."""
        sent = 0
        batch_max = self._config.server.audit_batch_max
        while True:
            batch = outbox.pending(batch_max)
            if not batch:
                return sent
            try:
                acked = self._transport.send_audit(batch)
            except ServerUnavailable as exc:
                self._unavailable(exc)
                return sent
            except ServerRejected:
                return sent
            self._available()
            before = outbox.size
            outbox.ack(acked)
            if outbox.size == before:
                return sent         # сервер ничего не подтвердил — не зацикливаемся
            sent += before - outbox.size

    def send_adaptation(self, buffer: AdaptationBuffer) -> dict[str, dict]:
        """Передаёт пакеты векторов для адаптации; отклонённые сервером
        (устаревшая версия шаблона, адаптация выключена) отбрасываются."""
        results: dict[str, dict] = {}
        for mode, (version, items) in buffer.pending().items():
            try:
                results[mode] = self._transport.submit_adaptation(self._sid, mode, version, items)
            except ServerUnavailable as exc:
                self._unavailable(exc)
                break
            except ServerRejected as exc:
                results[mode] = {"rejected_status": exc.status}
            self._available()
            buffer.clear(mode)
        return results
