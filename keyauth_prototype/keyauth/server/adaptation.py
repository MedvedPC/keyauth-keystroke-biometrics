"""Адаптация шаблона: плавное обновление по векторам успешных проверок.

Алгоритм «пул с якорем и полная перестройка» (решение от 10.10.2026).

1. Пул пользователя для (SID, станция, режим) состоит из якоря — эталонных
   векторов регистрации, которые не вытесняются, — и не более max_pool
   последних векторов успешных проверок (адаптивная часть, FIFO). Векторы
   хранятся зашифрованными (AES-256-GCM) и удаляются вместе с пользователем.

2. Приём пакета от станции. Станция присылает векторы проверок с оценкой не
   ниже adaptation_min_score и только по сеансам без инцидентов. Сервер станции
   не доверяет и проверяет сам: пакет должен относиться к текущей версии
   шаблона; каждый вектор оценивается по текущему шаблону и принимается, если
   s ≥ adaptation_min_score и он не «слишком близок» к шаблону
   (r ≥ replay_min_distance, критерий повтора); для окон — ещё покрытие
   признаков не ниже min_window_coverage. Почти совпадающие с уже имеющимися
   в пуле векторы отбрасываются (та же мера, что у RecentVectorsGuard).

3. Перестройка выполняется, когда накоплено не менее min_new новых векторов
   и с выпуска текущей версии прошло не менее min_interval_s. Обучающая
   выборка — якорь (n_a векторов) плюс k последних векторов адаптивной части,
   k ≤ max_new_share / (1 − max_new_share) · n_a, то есть доля новых векторов
   не превышает max_new_share. Шаблон строится теми же функциями, что при
   регистрации (build_login_template, build_continuous_template), с полной
   перекалибровкой d_ref скользящим контролем.

4. Контроль дрейфа. Дрейф — нормированное расстояние центра якоря до нового
   шаблона по масштабированной манхэттенской метрике:
        drift = d_MS(m_якоря; шаблон-кандидат) / d_ref,MS.
   Если drift ≤ max_drift, выпускается новая версия (source = adaptation);
   иначе кандидат сохраняется и ждёт подтверждения администратора в панели.
   Так постепенный увод шаблона к чужому ритму ограничен якорем и требует
   участия администратора.
"""
from __future__ import annotations

import json
import math
import secrets
import time
from typing import Optional

import numpy as np

from ..features.continuous import vectorize
from ..model.method import Method
from ..model.policy import Policy
from ..model.template import Template
from ..scoring.build import (
    build_continuous_template, build_login_template, validate_vectors, validate_windows,
)
from ..scoring.decision import TemplateScorer
from ..scoring.replay import RecentVectorsGuard
from .auditlog import ServerAuditLog
from .config import ServerConfig
from .errors import BadRequest, Conflict, Forbidden, NotFound
from .issuing import IssuingService, check_mode
from .repo import Repositories
from .sealing import Sealer


def _method(template: Template, name: str) -> Method:
    method = Method(name)
    if method not in template.available_methods():
        method = Method.MANHATTAN_SCALED
    return method


class TemplateSpace:
    """Перевод векторов режима в пространство признаков шаблона."""

    def __init__(self, template: Template) -> None:
        self.template = template
        self._order = list(template.feature_order)
        self._impute = dict(zip(template.feature_order, template.feature_mean))

    def vector(self, item: object) -> np.ndarray:
        if self.template.mode == "login":
            return np.asarray(item, dtype=float)
        return vectorize({k: tuple(v) for k, v in item.items()}, self._order, self._impute)

    def coverage(self, item: object) -> float:
        if self.template.mode == "login":
            return 1.0
        return sum(1 for name in self._order if name in item) / len(self._order)


def compute_drift(candidate: Template, anchors: list) -> float:
    """Нормированное расстояние центра якоря до шаблона-кандидата (MS-метрика)."""
    space = TemplateSpace(candidate)
    center = np.mean([space.vector(a) for a in anchors], axis=0)
    return float(TemplateScorer(candidate).normalized(center, Method.MANHATTAN_SCALED)[0])


class AdaptationService:
    def __init__(self, repos: Repositories, issuing: IssuingService, config: ServerConfig,
                 audit: ServerAuditLog, candidate_sealer: Sealer) -> None:
        self._r = repos
        self._issuing = issuing
        self._cfg = config
        self._audit = audit
        self._csealer = candidate_sealer

    # ------------------------------------------------------------------
    # Приём пакета
    # ------------------------------------------------------------------
    def submit(self, station_id: str, sid: str, mode: str, template_version: int,
               items: list) -> dict:
        """Обрабатывает пакет векторов успешных проверок от станции."""
        check_mode(mode)
        policy, _ = self._issuing.current_policy()
        with self._r.db.tx():
            self._issuing.check_station_user(station_id, sid)
            user = self._r.users.get(sid)
            if not policy.adaptation_enabled or not user["adaptation_enabled"]:
                raise Forbidden("адаптация шаблона выключена")
            current = self._issuing.latest_template(sid, station_id, mode)
            if current is None:
                raise NotFound("шаблона нет")
            template = current[1]
            if template.version != template_version:
                raise Conflict("пакет относится к устаревшей версии шаблона")
            if not 1 <= len(items) <= policy.adaptation_batch_max:
                raise BadRequest(f"ожидается от 1 до {policy.adaptation_batch_max} векторов")
            self._validate(template, items)

            accepted = self._select(template, policy, sid, station_id, items)
            for item in accepted:
                self._issuing.pool_add(sid, station_id, mode, "adaptive", item)
            self._evict(sid, station_id, mode)
            self._audit.append(source="server", kind="adaptation_batch", station_id=station_id,
                               sid=sid, details={"mode": mode, "accepted": len(accepted),
                                                 "rejected": len(items) - len(accepted)})
            outcome = self.maybe_rebuild(sid, station_id, mode, policy)
        return {"accepted": len(accepted), "rejected": len(items) - len(accepted),
                "new_version": outcome.get("version"),
                "pending_approval": outcome.get("pending", False)}

    def _validate(self, template: Template, items: list) -> None:
        try:
            if template.mode == "login":
                x = validate_vectors(items, self._cfg.build, min_rows=1)
                if x.shape[1] != len(template.feature_order):
                    raise BadRequest("длина векторов не совпадает с шаблоном")
            else:
                validate_windows(items, self._cfg.build)
        except ValueError as exc:
            raise BadRequest(str(exc)) from exc

    def _select(self, template: Template, policy: Policy, sid: str, station_id: str,
                items: list) -> list:
        """Отбор векторов: оценка по текущему шаблону, критерий повтора,
        покрытие окна, отсутствие почти совпадающих векторов в пуле."""
        space = TemplateSpace(template)
        scorer = TemplateScorer(template)
        method = _method(template, policy.login_method if template.mode == "login"
                         else policy.continuous_method)
        replay_method = _method(template, policy.replay_method)
        existing = [space.vector(v) for _, v in self._issuing.pool_items(
            sid, station_id, template.mode, "adaptive")]
        guard = RecentVectorsGuard(template.feature_mad, len(existing) + len(items) + 1,
                                   policy.recent_vectors_min_distance, existing)
        accepted = []
        for item in items:
            if space.coverage(item) < policy.min_window_coverage:
                continue
            vec = space.vector(item)
            if not np.all(np.isfinite(vec)):
                continue
            score = float(scorer.scores(vec, method)[0])
            r_replay = float(scorer.normalized(vec, replay_method)[0])
            if score < policy.adaptation_min_score or r_replay < policy.replay_min_distance:
                continue
            if guard.is_replay(vec):
                continue
            guard.remember(vec)
            accepted.append(item)
        return accepted

    def _evict(self, sid: str, station_id: str, mode: str) -> None:
        rows = self._r.pool.rows(sid, station_id, mode, "adaptive")
        excess = len(rows) - self._cfg.adapt.max_pool
        if excess > 0:
            self._r.pool.delete_ids(int(r["id"]) for r in rows[:excess])

    # ------------------------------------------------------------------
    # Перестройка
    # ------------------------------------------------------------------
    def maybe_rebuild(self, sid: str, station_id: str, mode: str, policy: Policy,
                      now: Optional[float] = None) -> dict:
        """Перестраивает шаблон, если выполнены условия; возвращает
        {"version": n} при выпуске, {"pending": True} при отправке на
        подтверждение, {} — если перестройка не нужна."""
        cfg = self._cfg.adapt
        now = time.time() if now is None else now
        if self._r.pool.count_unused(sid, station_id, mode) < cfg.min_new:
            return {}
        latest = self._r.templates.latest(sid, station_id, mode)
        if latest is None or now - latest["created_at"] < cfg.min_interval_s:
            return {}
        if self._r.candidates.has_pending(sid, station_id, mode):
            return {}
        anchors = self._issuing.pool_items(sid, station_id, mode, "anchor")
        adaptive = self._issuing.pool_items(sid, station_id, mode, "adaptive")
        k_max = math.floor(cfg.max_new_share / (1 - cfg.max_new_share) * len(anchors))
        k = min(len(adaptive), k_max, cfg.max_pool)
        if not anchors or k == 0:
            return {}
        chosen = [v for _, v in adaptive[-k:]]
        sample = [v for _, v in anchors] + chosen
        try:
            if mode == "login":
                candidate = build_login_template(sid, station_id, sample, self._cfg.build)
            else:
                candidate = build_continuous_template(sid, station_id, sample,
                                                      self._cfg.build, policy)
        except ValueError as exc:
            self._audit.append(source="server", kind="adaptation_failed", station_id=station_id,
                               sid=sid, details={"mode": mode, "reason": str(exc)[:200]})
            return {}
        drift = compute_drift(candidate, [v for _, v in anchors])
        used_ids = [i for i, _ in adaptive]
        parent = int(latest["version"])
        if drift > cfg.max_drift:
            rid = secrets.token_hex(16)
            payload = json.dumps({"template": candidate.to_dict(), "used_ids": used_ids},
                                 allow_nan=False).encode("utf-8")
            sealed = self._csealer.seal(payload, "candidate", sid, station_id, mode, rid)
            self._r.candidates.insert(sid, station_id, mode, parent, drift, rid, sealed)
            self._r.pool.mark_used(used_ids)
            self._audit.append(source="server", kind="adaptation_pending", station_id=station_id,
                               sid=sid, details={"mode": mode, "drift": round(drift, 4),
                                                 "parent": parent})
            return {"pending": True}
        version, _ = self._issuing.store_template(candidate, "adaptation", parent, "server")
        self._r.pool.mark_used(used_ids)
        return {"version": version, "drift": drift}

    # ------------------------------------------------------------------
    # Решение администратора по кандидату
    # ------------------------------------------------------------------
    def decide_candidate(self, cand_id: int, approve: bool, actor: str) -> Optional[int]:
        """Подтверждение или отклонение кандидата с большим дрейфом."""
        with self._r.db.tx():
            row = self._r.candidates.get(cand_id)
            if row is None or row["status"] != "pending":
                raise Conflict("кандидат не ожидает решения")
            sid, station, mode = row["sid"], row["station_id"], row["mode"]
            if not approve:
                self._r.candidates.decide(cand_id, "declined", actor)
                self._audit.append(source="admin", kind="adaptation_declined", actor=actor,
                                   station_id=station, sid=sid,
                                   details={"mode": mode, "candidate": cand_id})
                return None
            if self._r.templates.max_version(sid, station, mode) != row["parent_version"]:
                self._r.candidates.decide(cand_id, "declined", "server")
                raise Conflict("после кандидата выпущена новая версия шаблона")
            payload = json.loads(self._csealer.open(row["sealed"], "candidate", sid, station,
                                                    mode, row["rid"]))
            candidate = Template.from_dict(payload["template"])
            version, _ = self._issuing.store_template(candidate, "adaptation",
                                                      row["parent_version"], actor)
            self._r.candidates.decide(cand_id, "approved", actor)
            self._audit.append(source="admin", kind="adaptation_approved", actor=actor,
                               station_id=station, sid=sid,
                               details={"mode": mode, "candidate": cand_id, "version": version})
            return version

    def candidate_drift(self, cand_id: int) -> float:
        row = self._r.candidates.get(cand_id)
        if row is None:
            raise NotFound("кандидат не найден")
        return float(row["drift"])
