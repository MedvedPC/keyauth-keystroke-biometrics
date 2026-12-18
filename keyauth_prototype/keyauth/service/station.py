"""Служба станции: сборка слоёв в единый поток работы.

Координатор синхронный и платформонезависимый — его удобно проверять на
стенде и в тестах. Реальный цикл работы (потоки, именованные каналы, запуск
процесса экрана проверки) относится к платформенному слою Windows
(keyauth.platform_.windows) и инкременту 3 в части ОС.

Поток:
- события от агента приходят кадрами -> канал -> модуль непрерывного контроля;
- экран проверки присылает пароль и тайминги -> модуль входа; в
  заблокированном состоянии это повторная проверка (успех снимает блокировку);
- завершение агента или уход с рабочего стола проверки -> реактор.

Инкремент 4: пользователь идентифицируется SID (user_id), имя учётной записи
нужно только для LogonUserW. Пока шаблона непрерывного режима нет, события
идут в сбор окон периода обучения (TrainingCollector). Векторы успешных
проверок копятся в буфере адаптации (AdaptationBuffer) и по завершении сеанса
без инцидентов (end_session) ставятся в очередь на отправку серверу. Связь
с сервером (SyncManager) в координатор не встроена: при обновлении политики
или шаблонов цикл службы создаёт координатор заново из кэша.
"""
from __future__ import annotations

from typing import Iterable

from ..config import Config
from ..platform_.interface import HighResClock, SessionController
from ..scoring.decision import ContinuousScorer, TemplateScorer
from ..scoring.replay import RecentVectorsGuard
from .audit import AuditKind, AuditLog
from .cache import StationCache
from .channel import AgentChannel
from .login import LoginDecision, LoginVerifier
from .monitor import ContinuousMonitor
from .reaction import Reactor
from .training import AdaptationBuffer, IncidentTap, TrainingCollector


class StationService:
    def __init__(self, *, config: Config, cache: StationCache, clock: HighResClock,
                 session: SessionController, audit: AuditLog, user_id: str,
                 station_id: str) -> None:
        self._user = user_id
        self._station = station_id
        self._cfg = config
        self._session = session
        policy = cache.load_policy()
        if policy is None:
            raise ValueError("в кэше нет политики — требуется получение с сервера")
        self._policy = policy
        login_tmpl = cache.load_template("login")
        if login_tmpl is None:
            raise ValueError("нет шаблона входа — требуется регистрация на сервере")
        cont_tmpl = cache.load_template("continuous")
        self.adaptation = AdaptationBuffer(cache, policy, {
            "login": login_tmpl.version,
            "continuous": cont_tmpl.version if cont_tmpl else None})
        audit = IncidentTap(audit, self.adaptation.mark_dirty)
        self._audit = audit
        self._reactor = Reactor(session, audit)
        self._channel = AgentChannel(policy, clock.frequency(), audit)
        adapt = policy.adaptation_enabled

        login_scorer = TemplateScorer(login_tmpl)
        login_guard = RecentVectorsGuard(
            login_tmpl.feature_mad, policy.recent_vectors_count,
            policy.recent_vectors_min_distance,
            cache.load_recent("login", login_tmpl.version))
        self._login = LoginVerifier(
            login_scorer, policy, config.feature, login_guard, self._reactor, audit,
            verify_password=session.verify_windows_password,
            persist_recent=lambda v: cache.save_recent("login", login_tmpl.version, v),
            resolve_sid=session.account_sid,
            on_accepted=self.adaptation.add_login if adapt else None)

        # Шаблон непрерывного режима появляется после периода обучения;
        # до этого события идут в сбор окон обучения (без блокировок).
        self._monitor = None
        self.training = None
        if cont_tmpl is None:
            self.training = TrainingCollector(cache, policy, config.feature, audit)
        else:
            cont_guard = RecentVectorsGuard(
                cont_tmpl.feature_mad, policy.recent_vectors_count,
                policy.recent_vectors_min_distance,
                cache.load_recent("continuous", cont_tmpl.version))
            self._monitor = ContinuousMonitor(
                ContinuousScorer(cont_tmpl, policy), config.feature,
                policy.window_keystrokes, policy.window_step, cont_guard,
                self._reactor, audit,
                persist_recent=lambda v: cache.save_recent("continuous", cont_tmpl.version, v),
                on_accepted=self.adaptation.add_window if adapt else None,
                adaptation_min_score=policy.adaptation_min_score,
                replay_min_coverage=policy.replay_min_coverage)

    @property
    def blocked(self) -> bool:
        return bool(self._monitor and self._monitor.blocked)

    @property
    def confidence(self) -> float | None:
        """Уверенность непрерывного режима; None в период обучения."""
        return None if self._monitor is None else self._monitor.confidence

    @property
    def continuous_active(self) -> bool:
        return self._monitor is not None

    def on_agent_frames(self, frames: Iterable[bytes]) -> None:
        """Кадры от агента: в канал, затем — в модуль непрерывного контроля."""
        for frame in frames:
            self._channel.feed(frame)
        events = self._channel.drain()
        if not events:
            return
        if self._monitor is not None:
            if not self._monitor.blocked:
                self._monitor.add_events(events)
                self._monitor.process()
        elif self.training is not None:
            self.training.add_events(events)

    def submit_verification(self, username: str, password: str,
                            key_times: list[tuple[float, float]]) -> LoginDecision:
        """Данные с экрана проверки: вход или (если станция заблокирована)
        повторная проверка."""
        decision = self._login.attempt(username, password, key_times)
        if decision is LoginDecision.ACCEPT and self._monitor and self._monitor.blocked:
            self._monitor.reset()
            self._audit.emit(AuditKind.REVERIFY_PASSED, sid=self._user)
        return decision

    def end_session(self) -> None:
        """Завершение сеанса: векторы чистого сеанса — в очередь адаптации,
        собранные окна обучения — в кэш."""
        self.adaptation.end_session()
        if self.training is not None:
            self.training.persist()

    def on_session_logon(self, session_id: int) -> None:
        """Уведомление о входе в сеанс: экран проверки в сеансе пользователя
        (платформенный контроллер, если поддерживает)."""
        handler = getattr(self._session, "verify_session_logon", None)
        if handler is not None:
            handler(int(session_id))

    def on_agent_exit(self) -> None:
        self._reactor.on_agent_exit()

    def on_desktop_left(self) -> None:
        self._reactor.on_desktop_left()

    def on_desktop_timeout(self) -> None:
        """Пользователь дольше тайм-аута вне стола проверки (Winlogon/
        Ctrl+Alt+Del) — аудит и завершение сеанса."""
        self._reactor.on_desktop_timeout()
