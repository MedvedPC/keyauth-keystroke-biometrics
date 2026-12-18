"""Модуль аутентификации при входе и повторной проверки.

Экран проверки присылает службе имя пользователя, пароль и тайминги его ввода
(пары t_down/t_up по позициям, в секундах). Служба проверяет пароль через
LogonUserW (пароль не хранится), затем ритм его ввода по шаблону режима login.
Признаки извлекаются без ожидаемой длины, чтобы отличить смену пароля
(несовпадение длины вектора) от дефекта ввода. Повтор записанного ввода
проверяется по недавним принятым векторам перед принятием.

Шаблон привязан к SID учётной записи. После успешного LogonUserW служба
сверяет SID введённой учётной записи с SID владельца шаблона: верный пароль
другой учётной записи не даёт пройти проверку чужого сеанса.

Принятые векторы с оценкой не ниже adaptation_min_score передаются
обработчику on_accepted (буфер адаптации шаблона, keyauth.service.training).

FailOpenVerifier — открытый отказ (испорченный кэш, сервер недоступен,
fail_closed_on_corrupt_cache = False): вход только по паролю с событием
аудита. FailClosedVerifier — закрытый отказ: проверка невозможна, сеанс
завершается.
"""
from __future__ import annotations

from enum import Enum
from typing import Callable, Optional

import numpy as np

from ..config import FeatureConfig
from ..features import fixed_text
from ..scoring.decision import LoginOutcome, TemplateScorer, verify_login
from ..scoring.replay import RecentVectorsGuard
from ..model.policy import Policy
from .audit import AuditKind, AuditLog
from .reaction import Reactor


class LoginDecision(Enum):
    ACCEPT = "accept"                          # пароль и ритм верны
    RETRY = "retry"                            # дефект ввода — повторить
    WRONG_PASSWORD = "wrong_password"  # nosec B105 — значение перечисления, не пароль
    RITM_REJECT = "ritm_reject"                # ритм не соответствует
    REPLAY = "replay"                          # признаки повтора
    ACCOUNT_LOCKED = "account_locked"          # исчерпан лимит неудач ритма
    REREGISTRATION_REQUIRED = "reregistration" # вероятна смена пароля Windows
    ACCOUNT_MISMATCH = "account_mismatch"      # пароль верен, но учётная запись не владелец
    UNAVAILABLE = "unavailable"                # закрытый отказ: проверка невозможна


class LoginVerifier:
    def __init__(self, scorer: TemplateScorer, policy: Policy, feature_cfg: FeatureConfig,
                 guard: RecentVectorsGuard, reactor: Reactor, audit: AuditLog,
                 verify_password: Callable[[str, str], bool],
                 persist_recent: Optional[Callable[[list], None]] = None, *,
                 resolve_sid: Callable[[str], Optional[str]],
                 on_accepted: Optional[Callable[[list, float], None]] = None) -> None:
        if scorer.template.mode != "login":
            raise ValueError("нужен шаблон режима login")
        self._sid = scorer.template.user_id
        self._resolve_sid = resolve_sid
        self._on_accepted = on_accepted
        self._scorer = scorer
        self._policy = policy
        self._cfg = feature_cfg
        self._guard = guard
        self._reactor = reactor
        self._audit = audit
        self._verify_password = verify_password
        self._persist = persist_recent
        self.ritm_failures = 0

    def attempt(self, username: str, password: str,
                key_times: list[tuple[float, float]]) -> LoginDecision:
        if not self._verify_password(username, password):
            return LoginDecision.WRONG_PASSWORD   # неверный пароль учитывает Windows
        if self._resolve_sid(username) != self._sid:
            self._audit.emit(AuditKind.ACCOUNT_MISMATCH, sid=self._sid)
            return LoginDecision.ACCOUNT_MISMATCH
        vector = fixed_text.extract_repetition(key_times, self._cfg)   # без expected_length
        result = verify_login(self._scorer, self._policy, vector)
        if result.outcome is LoginOutcome.DEFECTIVE_INPUT:
            self._audit.emit(AuditKind.LOGIN_DEFECT)
            return LoginDecision.RETRY
        if result.outcome is LoginOutcome.TEMPLATE_MISMATCH:
            self._audit.emit(AuditKind.REREGISTRATION_REQUIRED, sid=self._sid)
            return LoginDecision.REREGISTRATION_REQUIRED
        if result.outcome is LoginOutcome.REPLAY:
            self._audit.emit(AuditKind.LOGIN_REPLAY, reason="too_close_to_template")
            return self._fail_ritm(username)
        if result.outcome is LoginOutcome.REJECT:
            return self._fail_ritm(username)
        # ACCEPT по шаблону: дополнительно проверяем повтор записанного ввода.
        vec = np.asarray(vector, dtype=float)
        if self._guard.is_replay(vec):
            self._audit.emit(AuditKind.LOGIN_REPLAY, reason="recent_vector")
            return self._fail_ritm(username)
        self._guard.remember(vec)
        if self._persist is not None:
            self._persist(self._guard.snapshot())
        self.ritm_failures = 0
        score = float(result.score or 0.0)
        self._audit.emit(AuditKind.LOGIN_SUCCESS, sid=self._sid, score=round(score, 4))
        if self._on_accepted is not None and score >= self._policy.adaptation_min_score:
            self._on_accepted(vec.tolist(), score)
        return LoginDecision.ACCEPT

    def _fail_ritm(self, username: str) -> LoginDecision:
        self.ritm_failures += 1
        if self.ritm_failures >= self._policy.max_ritm_failures:
            self.ritm_failures = 0
            self._audit.emit(AuditKind.ACCOUNT_LOCKED, sid=self._sid)
            self._reactor.logoff("ritm_failures_exceeded")
            return LoginDecision.ACCOUNT_LOCKED
        self._audit.emit(AuditKind.LOGIN_RITM_FAIL, sid=self._sid,
                         failures=self.ritm_failures)
        return LoginDecision.RITM_REJECT


class FailOpenVerifier:
    """Открытый отказ: шаблон недоступен (кэш испорчен, сервер недоступен),
    политика разрешает вход только по паролю. Каждый вход — событие аудита."""

    def __init__(self, sid: str, audit: AuditLog,
                 verify_password: Callable[[str, str], bool],
                 resolve_sid: Callable[[str], Optional[str]], reason: str) -> None:
        self._sid = sid
        self._audit = audit
        self._verify_password = verify_password
        self._resolve_sid = resolve_sid
        self._reason = reason

    def attempt(self, username: str, password: str,
                key_times: list[tuple[float, float]] | None = None) -> LoginDecision:
        """Проверяет только пароль и владельца учётной записи; ритм не оценивается."""
        if not self._verify_password(username, password):
            return LoginDecision.WRONG_PASSWORD
        if self._resolve_sid(username) != self._sid:
            self._audit.emit(AuditKind.ACCOUNT_MISMATCH, sid=self._sid)
            return LoginDecision.ACCOUNT_MISMATCH
        self._audit.emit(AuditKind.FAIL_OPEN, sid=self._sid, reason=self._reason)
        return LoginDecision.ACCEPT


class FailClosedVerifier:
    """Закрытый отказ: проверка невозможна (испорчен кэш при недоступном
    сервере или нечитаема политика). Любая попытка — завершение сеанса."""

    def __init__(self, sid: str, audit: AuditLog, reactor: Reactor, reason: str) -> None:
        self._sid = sid
        self._audit = audit
        self._reactor = reactor
        self._reason = reason

    def attempt(self, username: str, password: str,
                key_times: list[tuple[float, float]] | None = None) -> LoginDecision:
        """Не проверяет ничего: фиксирует отказ и завершает сеанс."""
        self._audit.emit(AuditKind.FAIL_CLOSED, sid=self._sid, reason=self._reason)
        self._reactor.logoff("fail_closed")
        return LoginDecision.UNAVAILABLE
