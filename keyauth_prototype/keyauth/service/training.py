"""Период обучения непрерывного режима и буфер адаптации шаблона (станция).

TrainingCollector. Пока шаблона непрерывного режима нет, модуль непрерывного
контроля работает без блокировок: поток нажатий режется на окна с размером
и шагом из политики, по каждому окну считаются агрегаты (extract_window),
события окна сразу отбрасываются. Признаки окон хранятся в зашифрованном
кэше станции до отправки серверу; после training_window_count окон
регистрируется событие TRAINING_COMPLETE и окна передаются серверу
(keyauth.service.enrollment). Окна с программно внедрёнными событиями
(LLKHF_INJECTED) в обучение не берутся.

AdaptationBuffer. Векторы признаков успешных проверок с оценкой не ниже
adaptation_min_score копятся в ОЗУ в пределах сеанса. При завершении сеанса
они переходят в зашифрованную очередь на отправку серверу, только если в
сеансе не было блокировок и инцидентов (IncidentTap); иначе отбрасываются:
векторы сеанса, в котором вероятна подмена пользователя, не должны сдвигать
шаблон. Сервер повторно оценивает векторы сам (keyauth.server.adaptation).

В кэше хранятся только агрегаты таймингов, без кодов клавиш и текста.
"""
from __future__ import annotations

from typing import Callable, Optional

from ..config import FeatureConfig
from ..crypto.errors import CryptoError
from ..features import continuous
from ..model.policy import Policy
from .audit import AuditEvent, AuditKind, AuditLog
from .cache import StationCache
from .windowing import WindowSlicer

TRAINING_RECORD = "training_continuous"
ADAPT_RECORD = "adaptation_queue"
MODES = ("login", "continuous")

# События, после которых векторы сеанса не используются для адаптации.
INCIDENT_KINDS = frozenset({
    AuditKind.CONTINUOUS_BLOCK, AuditKind.CONTINUOUS_REPLAY, AuditKind.LOGIN_REPLAY,
    AuditKind.LOGIN_RITM_FAIL, AuditKind.ACCOUNT_LOCKED, AuditKind.ACCOUNT_MISMATCH,
    AuditKind.CHANNEL_INCIDENT, AuditKind.DESKTOP_LEFT, AuditKind.AGENT_EXIT,
})


class IncidentTap(AuditLog):
    """Пропускает события в журнал и сообщает об инцидентах буферу адаптации."""

    def __init__(self, inner: AuditLog, on_incident: Callable[[AuditKind], None]) -> None:
        self._inner = inner
        self._on_incident = on_incident

    def record(self, event: AuditEvent) -> None:
        self._inner.record(event)
        if event.kind in INCIDENT_KINDS:
            self._on_incident(event.kind)


def _window_to_json(feats: dict) -> dict:
    return {name: [float(v[0]), int(v[1])] for name, v in feats.items()}


class TrainingCollector:
    def __init__(self, cache: StationCache, policy: Policy, feature_cfg: FeatureConfig,
                 audit: AuditLog, persist_every: int = 10) -> None:
        self._cache = cache
        self._target = policy.training_window_count
        self._cfg = feature_cfg
        self._audit = audit
        self._persist_every = max(1, persist_every)
        self._slicer = WindowSlicer(policy.window_keystrokes, policy.window_step)
        self._windows: list[dict] = self._load()
        self._unsaved = 0

    def _load(self) -> list[dict]:
        try:
            data = self._cache.load_data(TRAINING_RECORD)
        except CryptoError:
            return []             # повреждение уже зарегистрировано кэшем; обучение заново
        if not isinstance(data, dict) or not isinstance(data.get("windows"), list):
            return []
        return [w for w in data["windows"] if isinstance(w, dict)][: self._target]

    @property
    def complete(self) -> bool:
        return len(self._windows) >= self._target

    @property
    def collected(self) -> int:
        return len(self._windows)

    def windows(self) -> list[dict]:
        """Признаки собранных окон в порядке следования (для отправки серверу)."""
        return [dict(w) for w in self._windows]

    def add_events(self, events: list) -> None:
        """Режет поток на окна и сохраняет агрегаты окон периода обучения."""
        if self.complete:
            return
        self._slicer.add(events)
        for window in self._slicer.pop():
            if self.complete:
                break
            if any(e.injected for e in window):
                continue
            feats = continuous.extract_window(window, self._cfg)
            if not feats:
                continue
            self._windows.append(_window_to_json(feats))
            self._unsaved += 1
            if self.complete:
                self.persist()
                self._audit.emit(AuditKind.TRAINING_COMPLETE, windows=len(self._windows))
            elif self._unsaved >= self._persist_every:
                self.persist()

    def persist(self) -> None:
        self._cache.save_data(TRAINING_RECORD, {"windows": self._windows})
        self._unsaved = 0

    def clear(self) -> None:
        """После выпуска шаблона сервером собранные окна удаляются."""
        self._windows = []
        self._cache.delete_data(TRAINING_RECORD)


class AdaptationBuffer:
    def __init__(self, cache: StationCache, policy: Policy,
                 template_versions: dict[str, Optional[int]]) -> None:
        self._cache = cache
        self._limit = policy.adaptation_batch_max
        self._enabled = policy.adaptation_enabled
        self._versions = dict(template_versions)
        self._session: dict[str, list] = {m: [] for m in MODES}
        self.dirty = False

    # --- сеанс (ОЗУ) ---
    def add_login(self, vector: list, score: float) -> None:
        self._add("login", [float(v) for v in vector])

    def add_window(self, feats: dict, score: float) -> None:
        self._add("continuous", _window_to_json(feats))

    def _add(self, mode: str, item: object) -> None:
        if self._enabled and not self.dirty and len(self._session[mode]) < self._limit:
            self._session[mode].append(item)

    def mark_dirty(self, kind: AuditKind | None = None) -> None:
        """Инцидент в сеансе: векторы сеанса не пойдут в адаптацию."""
        self.dirty = True
        self._session = {m: [] for m in MODES}

    def end_session(self) -> None:
        """Конец сеанса: векторы чистого сеанса — в очередь на отправку."""
        if not self.dirty and any(self._session.values()):
            queue = self._load_queue()
            for mode, items in self._session.items():
                version = self._versions.get(mode)
                if not items or version is None:
                    continue
                entry = queue.get(mode)
                if not entry or entry.get("template_version") != version:
                    entry = {"template_version": version, "items": []}
                entry["items"] = (entry["items"] + items)[-self._limit:]
                queue[mode] = entry
            self._cache.save_data(ADAPT_RECORD, queue)
        self._session = {m: [] for m in MODES}
        self.dirty = False

    # --- очередь на отправку (кэш) ---
    def _load_queue(self) -> dict:
        try:
            data = self._cache.load_data(ADAPT_RECORD)
        except CryptoError:
            return {}
        return data if isinstance(data, dict) else {}

    def pending(self) -> dict[str, tuple[int, list]]:
        """Режим -> (версия шаблона, векторы) для отправки серверу."""
        out = {}
        for mode, entry in self._load_queue().items():
            if (mode in MODES and isinstance(entry, dict)
                    and isinstance(entry.get("template_version"), int)
                    and isinstance(entry.get("items"), list) and entry["items"]):
                out[mode] = (entry["template_version"], entry["items"])
        return out

    def clear(self, mode: str) -> None:
        queue = self._load_queue()
        if queue.pop(mode, None) is not None:
            self._cache.save_data(ADAPT_RECORD, queue)
