"""Выпуск и подпись шаблонов и политик, регистрация пользователей.

Версионирование (решение от 10.10.2026):
- шаблон: версия монотонна в пределах (SID, станция, режим) и выдаётся
  сервером как max+1 в транзакции; хранятся все версии с происхождением
  (enrollment — регистрация, adaptation — адаптация, reissue — перевыпуск)
  и родительской версией. Первая регистрация — версия 1, повторная —
  следующая по номеру, иначе станция отвергла бы её защитой от отката.
  Возврат к прежнему шаблону — перевыпуск его содержимого под новым номером;
- политика: одна общая, версия монотонна; изменение — новая подписанная версия.

Шаблоны хранятся в БД подписанными артефактами под AES-256-GCM (AD — SID,
станция, режим, версия). При чтении подпись проверяется повторно открытым
ключом сервера, то есть подмена записи в БД обнаруживается.

Права станции: станция и пользователь включены, пользователь закреплён за
станцией. Первая регистрация шаблона входа разрешена флагом enroll_allowed
привязки (ставит администратор), повторная — только по запросу, который
подтвердил администратор (срок действия — reenroll_ticket_ttl_s). Шаблон
непрерывного режима регистрируется после шаблона входа.
"""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import replace
from typing import Optional

from ..crypto.artifacts import issue_policy, issue_template, open_policy, open_template
from ..crypto.ed25519 import Ed25519Verifier
from ..crypto.errors import CryptoError
from ..model.policy import Policy
from ..model.template import MODES, Template
from ..scoring.build import build_continuous_template, build_login_template
from .auditlog import ServerAuditLog
from .config import ServerConfig
from .errors import BadRequest, Conflict, Forbidden, NotFound
from .keys import KeyProvider
from .repo import Repositories
from .sealing import Sealer

MAX_LOGIN_SAMPLES = 100


def check_mode(mode: str) -> None:
    if mode not in MODES:
        raise BadRequest("mode: ожидается login или continuous")


class IssuingService:
    def __init__(self, repos: Repositories, keys: KeyProvider, config: ServerConfig,
                 audit: ServerAuditLog) -> None:
        self._r = repos
        self._keys = keys
        self._cfg = config
        self._audit = audit
        self._verifier = Ed25519Verifier()
        self._tsealer = Sealer(keys.subkey("template"))
        self._psealer = Sealer(keys.subkey("pool"))

    # ------------------------------------------------------------------
    # Политика
    # ------------------------------------------------------------------
    def current_policy(self) -> tuple[Policy, bytes]:
        """Действующая политика и её подписанный артефакт (подпись проверяется)."""
        row = self._r.policies.latest()
        if row is None:
            raise NotFound("политика не выпущена")
        blob = bytes(row["signed"])
        try:
            policy = open_policy(blob, self._verifier, self._keys.public_key(),
                                 accepted_version=None)
        except CryptoError as exc:
            raise RuntimeError("политика в БД не прошла проверку подписи") from exc
        return policy, blob

    def ensure_policy(self) -> Policy:
        """Выпускает политику версии 1 со значениями по умолчанию, если её нет."""
        with self._r.db.tx():
            if self._r.policies.latest() is None:
                self._store_policy(Policy(), "server")
        return self.current_policy()[0]

    def _store_policy(self, policy: Policy, actor: str) -> bytes:
        blob = issue_policy(policy, self._keys.signer(), self._keys.signing_key())
        self._r.policies.insert(policy.version, actor, blob)
        self._audit.append(source="admin" if actor != "server" else "server",
                           kind="policy_issued", actor=actor if actor != "server" else None,
                           details={"version": policy.version})
        return blob

    def issue_policy(self, changes: dict, actor: str) -> Policy:
        """Новая версия политики: текущие значения + изменения администратора.

        Структура и диапазоны проверяет Policy; версию и схему задаёт сервер.
        """
        if not isinstance(changes, dict):
            raise BadRequest("ожидается набор параметров")
        with self._r.db.tx():
            current, _ = self.current_policy()
            data = current.to_dict()
            data.update({k: v for k, v in changes.items()
                         if k not in ("version", "schema_version")})
            data["version"] = current.version + 1
            try:
                policy = Policy.from_dict(data)
            except (ValueError, TypeError) as exc:
                raise BadRequest(str(exc)) from exc
            self._store_policy(policy, actor)
        return policy

    # ------------------------------------------------------------------
    # Шаблоны: хранение
    # ------------------------------------------------------------------
    def _open_row(self, row) -> tuple[bytes, Template]:
        sid, station, mode, version = row["sid"], row["station_id"], row["mode"], row["version"]
        try:
            blob = self._tsealer.open(row["sealed"], "template", sid, station, mode, version)
            template = open_template(blob, self._verifier, self._keys.public_key(),
                                     user_id=sid, station_id=station, mode=mode,
                                     accepted_version=None)
        except CryptoError as exc:
            raise RuntimeError("шаблон в БД не прошёл проверку целостности") from exc
        if template.version != version:
            raise RuntimeError("версия шаблона в БД не совпадает с записью")
        return blob, template

    def latest_template(self, sid: str, station_id: str,
                        mode: str) -> Optional[tuple[bytes, Template]]:
        row = self._r.templates.latest(sid, station_id, mode)
        return None if row is None else self._open_row(row)

    def template_version(self, sid: str, station_id: str, mode: str,
                         version: int) -> tuple[bytes, Template]:
        row = self._r.templates.get(sid, station_id, mode, version)
        if row is None:
            raise NotFound("версия шаблона не найдена")
        return self._open_row(row)

    def store_template(self, template: Template, source: str, parent: Optional[int],
                       actor: str) -> tuple[int, bytes]:
        """Присваивает следующую версию, подписывает и сохраняет шаблон."""
        with self._r.db.tx():
            sid, station, mode = template.user_id, template.station_id, template.mode
            version = self._r.templates.max_version(sid, station, mode) + 1
            template = replace(template, version=version, created_at=time.time())
            template.validate()
            blob = issue_template(template, self._keys.signer(), self._keys.signing_key())
            sealed = self._tsealer.seal(blob, "template", sid, station, mode, version)
            self._r.templates.insert(sid, station, mode, version, source, parent, actor, sealed)
            self._audit.append(source="server", kind="template_issued", station_id=station,
                               sid=sid, actor=actor if actor != "server" else None,
                               details={"mode": mode, "version": version, "source": source,
                                        "parent": parent})
        return version, blob

    # ------------------------------------------------------------------
    # Пул векторов (зашифрованные векторы признаков)
    # ------------------------------------------------------------------
    def pool_add(self, sid: str, station_id: str, mode: str, kind: str, item: object) -> None:
        rid = secrets.token_hex(16)
        payload = json.dumps(item, separators=(",", ":"), allow_nan=False).encode("utf-8")
        sealed = self._psealer.seal(payload, "pool", sid, station_id, mode, kind, rid)
        self._r.pool.add(sid, station_id, mode, kind, rid, sealed)

    def pool_items(self, sid: str, station_id: str, mode: str, kind: str) -> list[tuple[int, object]]:
        """(id, вектор) записей пула по порядку добавления."""
        out = []
        for row in self._r.pool.rows(sid, station_id, mode, kind):
            try:
                plain = self._psealer.open(row["sealed"], "pool", sid, station_id, mode,
                                           kind, row["rid"])
            except CryptoError as exc:
                raise RuntimeError("запись пула векторов не прошла проверку целостности") from exc
            out.append((int(row["id"]), json.loads(plain)))
        return out

    # ------------------------------------------------------------------
    # Права станции
    # ------------------------------------------------------------------
    def check_station_user(self, station_id: str, sid: str):
        """Станция включена, пользователь включён и закреплён за станцией."""
        station = self._r.stations.get(station_id)
        if station is None or not station["enabled"]:
            raise Forbidden("станция не зарегистрирована или отключена")
        user = self._r.users.get(sid)
        binding = self._r.users.binding(sid, station_id)
        if user is None or not user["enabled"] or binding is None:
            raise Forbidden("пользователь не закреплён за станцией")
        return binding

    def _enrollment_ticket(self, station_id: str, sid: str, mode: str,
                           first_allowed: bool) -> Optional[int]:
        """Номер подтверждённого запроса повторной регистрации или None для
        первой регистрации; Forbidden, если регистрация не разрешена."""
        existing = self._r.templates.latest(sid, station_id, mode)
        if existing is None and first_allowed:
            return None
        request = self._r.reenroll.find_open(sid, station_id, mode)
        if (request is not None and request["status"] == "approved"
                and request["expires_at"] is not None and request["expires_at"] > time.time()):
            return int(request["id"])
        raise Forbidden("регистрация не разрешена: нужен подтверждённый администратором запрос")

    # ------------------------------------------------------------------
    # Регистрация
    # ------------------------------------------------------------------
    def enroll_login(self, station_id: str, sid: str,
                     vectors: list[list[float]]) -> tuple[int, bytes]:
        """Шаблон входа по эталонным векторам пароля от службы станции."""
        policy, _ = self.current_policy()
        with self._r.db.tx():
            binding = self.check_station_user(station_id, sid)
            ticket = self._enrollment_ticket(station_id, sid, "login",
                                             bool(binding["enroll_allowed"]))
            if not policy.n_reference_samples <= len(vectors) <= MAX_LOGIN_SAMPLES:
                raise BadRequest(f"ожидается от {policy.n_reference_samples} эталонных векторов")
            try:
                template = build_login_template(sid, station_id, vectors, self._cfg.build)
            except ValueError as exc:
                raise BadRequest(str(exc)) from exc
            return self._finish_enrollment(template, vectors, ticket, binding)

    def enroll_continuous(self, station_id: str, sid: str,
                          windows: list[dict]) -> tuple[int, bytes]:
        """Шаблон непрерывного режима по окнам периода обучения."""
        policy, _ = self.current_policy()
        with self._r.db.tx():
            binding = self.check_station_user(station_id, sid)
            if self._r.templates.latest(sid, station_id, "login") is None:
                raise Conflict("сначала регистрируется шаблон входа")
            ticket = self._enrollment_ticket(station_id, sid, "continuous", True)
            if not policy.training_window_count <= len(windows) <= self._cfg.api.max_continuous_windows:
                raise BadRequest(f"ожидается от {policy.training_window_count} окон")
            try:
                template = build_continuous_template(sid, station_id, windows,
                                                     self._cfg.build, policy)
            except ValueError as exc:
                raise BadRequest(str(exc)) from exc
            return self._finish_enrollment(template, windows, ticket, binding)

    def _finish_enrollment(self, template: Template, items: list, ticket: Optional[int],
                           binding) -> tuple[int, bytes]:
        sid, station, mode = template.user_id, template.station_id, template.mode
        previous = self._r.templates.max_version(sid, station, mode) or None
        version, blob = self.store_template(template, "enrollment", previous, "server")
        # Новая регистрация начинает пул заново: эталонные векторы — якорь.
        self._r.pool.clear_owner(sid, station, mode)
        for item in items:
            self.pool_add(sid, station, mode, "anchor", item)
        self._r.candidates.decline_pending(sid, station, mode, "server")
        if ticket is not None:
            self._r.reenroll.set_status(ticket, "used")
        if mode == "login" and binding["enroll_allowed"]:
            self._r.users.set_enroll_allowed(sid, station, False)
        return version, blob

    # ------------------------------------------------------------------
    # Повторная регистрация
    # ------------------------------------------------------------------
    def request_reenrollment(self, station_id: str, sid: str, mode: str) -> tuple[int, str]:
        check_mode(mode)
        with self._r.db.tx():
            self.check_station_user(station_id, sid)
            existing = self._r.reenroll.find_open(sid, station_id, mode)
            if existing is not None:
                return int(existing["id"]), self._status(existing)
            req_id = self._r.reenroll.create(sid, station_id, mode)
            self._audit.append(source="server", kind="reenroll_requested",
                               station_id=station_id, sid=sid,
                               details={"mode": mode, "request": req_id})
        return req_id, "pending"

    def _status(self, row) -> str:
        if (row["status"] == "approved" and row["expires_at"] is not None
                and row["expires_at"] <= time.time()):
            self._r.reenroll.set_status(int(row["id"]), "expired")
            return "expired"
        return row["status"]

    def reenrollment_status(self, station_id: str, sid: str, req_id: int) -> str:
        row = self._r.reenroll.get(req_id)
        if row is None or row["station_id"] != station_id or row["sid"] != sid:
            raise NotFound("запрос не найден")
        return self._status(row)

    def decide_reenrollment(self, req_id: int, approve: bool, actor: str) -> None:
        with self._r.db.tx():
            row = self._r.reenroll.get(req_id)
            if row is None or row["status"] != "pending":
                raise Conflict("запрос не ожидает решения")
            expires = time.time() + self._cfg.reenroll_ticket_ttl_s if approve else None
            self._r.reenroll.decide(req_id, "approved" if approve else "declined", actor, expires)
            self._audit.append(source="admin", kind="reenroll_approved" if approve
                               else "reenroll_declined", actor=actor,
                               station_id=row["station_id"], sid=row["sid"],
                               details={"request": req_id, "mode": row["mode"]})

    # ------------------------------------------------------------------
    # Действия администратора над шаблонами
    # ------------------------------------------------------------------
    def reissue_template(self, sid: str, station_id: str, mode: str, version: int,
                         actor: str) -> int:
        """Перевыпуск содержимого прежней версии под новым номером."""
        check_mode(mode)
        with self._r.db.tx():
            _, template = self.template_version(sid, station_id, mode, version)
            new_version, _ = self.store_template(template, "reissue", version, actor)
            self._audit.append(source="admin", kind="template_reissued", actor=actor,
                               station_id=station_id, sid=sid,
                               details={"mode": mode, "from": version, "version": new_version})
        return new_version
