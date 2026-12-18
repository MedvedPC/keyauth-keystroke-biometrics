"""API сервера управления для рабочих станций (/api/v1).

Канал — TLS с взаимной аутентификацией (keyauth.server.tlsident). Станция
определяется только по сертификату клиента: CN — идентификатор станции,
отпечаток SHA-256 сверяется с зарегистрированным в БД. Поля запроса станцию
не определяют; пользователь (SID) из пути должен быть закреплён за этой
станцией.

Версионирование API: префикс /api/v1; в пределах v1 допускаются только
совместимые добавления, несовместимые изменения — /api/v2. Формат артефактов
версионируется отдельно (format подписанного конверта, schema_version
шаблона и политики).

Ресурсы:
    GET  /api/v1/policy?have=N                       подписанная политика | 304
    GET  /api/v1/users/{sid}/templates/{mode}?have=N подписанный шаблон | 304 | 404
    POST /api/v1/users/{sid}/enrollment/login        эталонные векторы -> шаблон (201)
    POST /api/v1/users/{sid}/enrollment/continuous   окна обучения -> шаблон (201)
    POST /api/v1/users/{sid}/reenrollment-requests   запрос повторной регистрации (201)
    GET  /api/v1/users/{sid}/reenrollment-requests/{id}   статус запроса
    POST /api/v1/users/{sid}/adaptation/{mode}       векторы успешных проверок
    POST /api/v1/audit                               события журнала аудита станции

Безопасная обработка: тела запросов проверяются моделями pydantic (лишние
поля запрещены, длины ограничены) и затем функциями проверки scoring.build;
размер тела ограничен; ответы об ошибках краткие, без входных данных и
трассировок; документация OpenAPI отключена.

Модуль намеренно без «from __future__ import annotations»: FastAPI разбирает
аннотации параметров во время выполнения, а псевдоним Station объявлен
внутри create_station_app.
"""

import base64
import logging
from typing import Annotated, Any, Optional

from fastapi import Depends, FastAPI, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from ..model.ids import is_sid
from ..service.audit import AuditKind
from .auditlog import sanitize_fields
from .context import ServerContext
from .errors import BadRequest, Forbidden, ServerError
from .tlsident import certificate_identity, peer_certificate

log = logging.getLogger("keyauth.server.api")

SID_PATTERN = r"^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$"
MODE_PATTERN = r"^(login|continuous)$"
AUDIT_KINDS = frozenset(k.value for k in AuditKind)

FiniteFloat = Annotated[float, Field(allow_inf_nan=False)]
SidPath = Annotated[str, Path(pattern=SID_PATTERN, max_length=200)]
ModePath = Annotated[str, Path(pattern=MODE_PATTERN)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnrollLoginBody(_Strict):
    vectors: list[Annotated[list[FiniteFloat], Field(min_length=1, max_length=400)]] = \
        Field(min_length=1, max_length=100)


WindowFeatures = Annotated[dict[Annotated[str, Field(max_length=64)],
                                tuple[FiniteFloat, int]], Field(min_length=1, max_length=400)]


class EnrollContinuousBody(_Strict):
    windows: list[WindowFeatures] = Field(min_length=1, max_length=5000)


class ReenrollBody(_Strict):
    mode: str = Field(pattern=MODE_PATTERN)


class AdaptationBody(_Strict):
    template_version: int = Field(ge=1)
    items: list[Any] = Field(min_length=1, max_length=1000)


class AuditEventIn(_Strict):
    seq: int = Field(ge=1)
    kind: str = Field(max_length=64)
    at: FiniteFloat = Field(gt=0)
    fields: dict[str, Any] = Field(default_factory=dict, max_length=64)


class AuditBody(_Strict):
    events: list[AuditEventIn] = Field(min_length=1, max_length=5000)


def _artifact(version: int, blob: bytes) -> dict:
    return {"version": version, "artifact": base64.b64encode(blob).decode("ascii")}


class BodyLimitMiddleware:
    """Ограничение размера тела запроса (413 при превышении)."""

    def __init__(self, app, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        for name, value in scope.get("headers") or []:
            if name == b"content-length":
                try:
                    too_big = int(value) > self.max_bytes
                except ValueError:
                    too_big = True
                if too_big:
                    await JSONResponse({"detail": "тело запроса слишком велико"},
                                       status_code=413)(scope, receive, send)
                    return
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge()
            return message

        try:
            await self.app(scope, limited_receive, send)
        except _BodyTooLarge:
            await JSONResponse({"detail": "тело запроса слишком велико"},
                               status_code=413)(scope, receive, send)


class _BodyTooLarge(Exception):
    pass


def create_station_app(ctx: ServerContext) -> FastAPI:
    """Приложение API станций (запускается под uvicorn с обязательным
    сертификатом клиента, см. keyauth.server.cli)."""
    app = FastAPI(title="keyauth station API", docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.add_middleware(BodyLimitMiddleware, max_bytes=ctx.config.api.max_body_bytes)
    issuing, adaptation, repos = ctx.issuing, ctx.adaptation, ctx.repos

    @app.exception_handler(ServerError)
    async def _server_error(request: Request, exc: ServerError):
        return JSONResponse({"detail": str(exc)[:300]}, status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        # Входные значения (векторы признаков) в ответ не возвращаются.
        return JSONResponse({"detail": "некорректные данные запроса"}, status_code=422)

    @app.exception_handler(Exception)
    async def _internal_error(request: Request, exc: Exception):
        log.error("ошибка обработки запроса: %s", type(exc).__name__)
        return JSONResponse({"detail": "внутренняя ошибка сервера"}, status_code=500)

    def station_identity(request: Request) -> str:
        """Идентификатор станции по сертификату клиента (mTLS)."""
        pem = peer_certificate(request.scope)
        if pem is None:
            raise Forbidden("требуется сертификат станции")
        try:
            station_id, fingerprint = certificate_identity(pem)
        except ValueError as exc:
            raise Forbidden("сертификат станции не принят") from exc
        row = repos.stations.get(station_id)
        if row is None or not row["enabled"] or row["cert_sha256"] != fingerprint:
            raise Forbidden("станция не зарегистрирована, отключена или сертификат отозван")
        return station_id

    app.state.station_identity = station_identity
    Station = Annotated[str, Depends(station_identity)]

    @app.get("/api/v1/policy")
    def get_policy(station: Station,
                   have: Annotated[Optional[int], Query(ge=0)] = None):
        policy, blob = issuing.current_policy()
        if have is not None and have >= policy.version:
            return Response(status_code=304)
        return _artifact(policy.version, blob)

    @app.get("/api/v1/users/{sid}/templates/{mode}")
    def get_template(station: Station, sid: SidPath, mode: ModePath,
                     have: Annotated[Optional[int], Query(ge=0)] = None):
        issuing.check_station_user(station, sid)
        found = issuing.latest_template(sid, station, mode)
        if found is None:
            return JSONResponse({"detail": "шаблона нет"}, status_code=404)
        blob, template = found
        if have is not None and have >= template.version:
            return Response(status_code=304)
        return _artifact(template.version, blob)

    @app.post("/api/v1/users/{sid}/enrollment/login", status_code=201)
    def enroll_login(station: Station, sid: SidPath, body: EnrollLoginBody):
        version, blob = issuing.enroll_login(station, sid, body.vectors)
        return _artifact(version, blob)

    @app.post("/api/v1/users/{sid}/enrollment/continuous", status_code=201)
    def enroll_continuous(station: Station, sid: SidPath, body: EnrollContinuousBody):
        windows = [{name: [mean, count] for name, (mean, count) in w.items()}
                   for w in body.windows]
        version, blob = issuing.enroll_continuous(station, sid, windows)
        return _artifact(version, blob)

    @app.post("/api/v1/users/{sid}/reenrollment-requests", status_code=201)
    def request_reenrollment(station: Station, sid: SidPath, body: ReenrollBody):
        req_id, status = issuing.request_reenrollment(station, sid, body.mode)
        return {"id": req_id, "status": status}

    @app.get("/api/v1/users/{sid}/reenrollment-requests/{req_id}")
    def reenrollment_status(station: Station, sid: SidPath,
                            req_id: Annotated[int, Path(ge=1)]):
        return {"id": req_id, "status": issuing.reenrollment_status(station, sid, req_id)}

    @app.post("/api/v1/users/{sid}/adaptation/{mode}")
    def submit_adaptation(station: Station, sid: SidPath, mode: ModePath,
                          body: AdaptationBody):
        return adaptation.submit(station, sid, mode, body.template_version, body.items)

    @app.post("/api/v1/audit")
    def receive_audit(station: Station, body: AuditBody):
        if len(body.events) > ctx.config.api.audit_batch_max:
            raise BadRequest("слишком много событий в пакете")
        events = sorted(body.events, key=lambda e: e.seq)
        cleaned = []
        for event in events:
            if event.kind not in AUDIT_KINDS:
                raise BadRequest("неизвестный вид события")
            try:
                fields = sanitize_fields(event.fields, ctx.config.api.audit_fields_max,
                                         ctx.config.api.audit_value_max_len)
            except ValueError as exc:
                raise BadRequest(str(exc)) from exc
            cleaned.append((event, fields))
        with ctx.db.tx():
            last = int(repos.stations.get(station)["last_audit_seq"])
            for event, fields in cleaned:
                if event.seq <= last:
                    continue            # повтор уже принятого события
                if event.seq != last + 1:
                    ctx.audit.append(source="server", kind="audit_gap", station_id=station,
                                     details={"expected": last + 1, "received": event.seq})
                sid = fields.get("sid")
                ctx.audit.append(source="station", kind=event.kind, at=event.at,
                                 station_id=station, sid=sid if is_sid(sid) else None,
                                 station_seq=event.seq, details=fields)
                last = event.seq
            repos.stations.set_last_audit_seq(station, last)
        return {"acked_up_to": last}

    return app
