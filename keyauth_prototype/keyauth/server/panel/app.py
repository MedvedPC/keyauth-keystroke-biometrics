"""Веб-панель администратора (FastAPI + Jinja2 + HTMX).

Разделы: обзор, пользователи (SID, привязка к станциям, разрешение
регистрации, адаптация, удаление вместе с биометрическими данными), станции
(регистрация по отпечатку сертификата, отключение), политика (форма ->
проверка Policy -> новая подписанная версия, история), шаблоны (версии,
происхождение, перевыпуск), запросы повторной регистрации, кандидаты
адаптации, журналы (фильтры, проверка целостности цепочки), администраторы.

Роли: admin — все операции; auditor — только обзор и журналы (минимальные
права). Все изменяющие действия — POST с проверкой CSRF-токена и заголовка
Origin; каждое действие администратора записывается в журнал сервера.
Шаблоны Jinja2 с автоэкранированием; скрипты только с собственного адреса
(htmx — локальная копия), политика безопасности содержимого запрещает
встроенные скрипты и стили.

Инкремент 5: второй фактор — TOTP (RFC 6238, совместим с Google
Authenticator). После верного пароля сеанс находится на этапе totp (ввод кода)
или enroll (подключение TOTP, если оно обязательно и ещё не выполнено) и
открывает только страницу этапа; полный сеанс выдаётся после верного кода.
Секреты TOTP хранятся под AES-256-GCM (подключ totp). Сброс TOTP — другим
администратором или командой reset-totp. Журнал: просмотр контрольной точки
срока хранения, очистка по сроку и фиксация конца журнала (роль admin),
проверка целостности с учётом контрольной точки и якоря.

Модуль без «from __future__ import annotations»: FastAPI разбирает аннотации
параметров во время выполнения.
"""
import os
import re
import secrets
import time
from dataclasses import fields as dc_fields
from typing import Annotated, Optional

import jinja2
from fastapi import Depends, FastAPI, Form, Path, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ...model.ids import is_sid, is_station_id
from ...model.method import METHOD_NAMES
from ...model.policy import Policy
from ...model.template import MODES
from ..context import ServerContext
from ...crypto.errors import CryptoError
from ..errors import BadRequest, Conflict, Forbidden, NotFound, ServerError
from ..sealing import Sealer
from ..tlsident import certificate_identity, fingerprint_pem
from . import totp
from .security import LoginThrottle, PasswordHasher, SessionInfo, SessionManager, tokens_equal

PANEL_DIR = os.path.dirname(os.path.abspath(__file__))
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
ROLES = ("admin", "auditor")
MAX_PASSWORD_LEN = 256

# Подписи параметров политики (они же — таблица параметров в записке).
POLICY_LABELS = {
    "window_keystrokes": "Размер окна, нажатий",
    "window_step": "Шаг окна, нажатий",
    "training_window_count": "Окон в периоде обучения",
    "continuous_threshold": "Порог оценки окна",
    "confidence_decay": "Коэффициент накопления уверенности λ",
    "confidence_block": "Порог уверенности для блокировки",
    "continuous_method": "Метод непрерывного режима",
    "min_window_coverage": "Минимальное покрытие признаков окна",
    "n_reference_samples": "Эталонных вводов пароля",
    "login_threshold": "Порог проверки ритма пароля",
    "max_ritm_failures": "Лимит неудачных проверок ритма",
    "login_method": "Метод проверки при входе",
    "replay_min_distance": "Порог детектора повтора r",
    "replay_method": "Метод критерия повтора",
    "max_injected_per_window": "Внедрённых событий в окне",
    "recent_vectors_count": "Недавних векторов K",
    "recent_vectors_min_distance": "Порог совпадения с недавним вектором",
    "adaptation_enabled": "Адаптация шаблона включена",
    "adaptation_min_score": "Минимальная оценка для адаптации",
    "adaptation_batch_max": "Векторов в пакете адаптации",
    "fail_closed_on_corrupt_cache": "Закрытый отказ при испорченном кэше",
    "quota_max_events_per_sec": "Квота событий в секунду",
    "quota_max_message_bytes": "Квота размера сообщения, байт",
}


class _LoginRequired(Exception):
    pass


class _RoleRequired(Exception):
    pass


class _StageRequired(Exception):
    """Сеанс на промежуточном этапе входа: перенаправить на страницу этапа."""

    def __init__(self, stage: str) -> None:
        super().__init__(stage)
        self.stage = stage


STAGE_PAGES = {"totp": "/login/totp", "enroll": "/account/totp"}


def _ts(value: Optional[float]) -> str:
    return "" if value is None else time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(value))


def policy_form_fields(policy: Policy) -> list[dict]:
    """Описание полей формы политики: имя, подпись, тип, значение."""
    out = []
    data = policy.to_dict()
    for f in dc_fields(Policy):
        if f.name in ("schema_version", "version"):
            continue
        value = data[f.name]
        if isinstance(value, bool):
            kind = "bool"
        elif f.name.endswith("_method"):
            kind = "method"
        elif isinstance(value, int):
            kind = "int"
        else:
            kind = "float"
        out.append({"name": f.name, "label": POLICY_LABELS.get(f.name, f.name),
                    "kind": kind, "value": value})
    return out


def parse_policy_form(form, policy: Policy) -> dict:
    """Значения формы политики -> словарь изменений (типы по текущей политике)."""
    changes = {}
    for spec in policy_form_fields(policy):
        raw = form.get(spec["name"])
        if raw is None or len(str(raw)) > 64:
            raise BadRequest(f"{spec['label']}: значение отсутствует")
        raw = str(raw).strip()
        try:
            if spec["kind"] == "bool":
                if raw not in ("true", "false"):
                    raise ValueError
                changes[spec["name"]] = raw == "true"
            elif spec["kind"] == "int":
                changes[spec["name"]] = int(raw)
            elif spec["kind"] == "float":
                changes[spec["name"]] = float(raw)
            else:
                if raw not in METHOD_NAMES:
                    raise ValueError
                changes[spec["name"]] = raw
        except ValueError as exc:
            raise BadRequest(f"{spec['label']}: недопустимое значение") from exc
    return changes


def create_panel_app(ctx: ServerContext) -> FastAPI:
    cfg = ctx.config.panel
    repos, issuing, adaptation, audit = ctx.repos, ctx.issuing, ctx.adaptation, ctx.audit
    hasher = PasswordHasher(cfg.scrypt_n, cfg.scrypt_r, cfg.scrypt_p)
    sessions = SessionManager(repos, cfg)
    throttle = LoginThrottle(repos, cfg)
    totp_sealer = Sealer(ctx.keys.subkey("totp"))
    cookie_name = "__Host-keyauth_session" if cfg.secure_cookies else "keyauth_session"
    login_cookie_name = "__Host-keyauth_login" if cfg.secure_cookies else "keyauth_login"
    login_csrf_ttl_s = 600

    app = FastAPI(title="keyauth admin", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=os.path.join(PANEL_DIR, "static")), name="static")
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(PANEL_DIR, "templates")),
                             autoescape=True)
    env.filters["ts"] = _ts
    templates = Jinja2Templates(env=env)
    app.state.hasher = hasher

    # ------------------------------------------------------------------
    # Заголовки безопасности
    # ------------------------------------------------------------------
    csp = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
           "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; "
           "base-uri 'none'; object-src 'none'")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = csp
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        if cfg.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    # ------------------------------------------------------------------
    # Отрисовка и ошибки
    # ------------------------------------------------------------------
    def render(request: Request, name: str, info: Optional[SessionInfo] = None,
               code: int = 200, **context) -> HTMLResponse:
        full = info if info is not None and info.stage == "full" else None
        context.update({"me": full, "csrf": info.csrf_token if info else "",
                        "is_admin": bool(full and full.role == "admin")})
        return templates.TemplateResponse(request, name, context, status_code=code)

    @app.exception_handler(_LoginRequired)
    async def _login_required(request: Request, exc: _LoginRequired):
        if request.headers.get("HX-Request"):
            return Response(status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(_StageRequired)
    async def _stage_required(request: Request, exc: _StageRequired):
        target = STAGE_PAGES.get(exc.stage, "/login")
        if request.headers.get("HX-Request"):
            return Response(status_code=401, headers={"HX-Redirect": target})
        return RedirectResponse(target, status_code=303)

    @app.exception_handler(_RoleRequired)
    async def _role_required(request: Request, exc: _RoleRequired):
        return render(request, "message.html", None, code=403,
                      title="Нет прав", message="Операция доступна только роли admin.")

    @app.exception_handler(ServerError)
    async def _server_error(request: Request, exc: ServerError):
        info = sessions.resolve(request.cookies.get(cookie_name))
        return render(request, "message.html", info, code=exc.status,
                      title="Операция не выполнена", message=str(exc)[:300])

    # ------------------------------------------------------------------
    # Зависимости: сеанс, роль, CSRF, Origin
    # ------------------------------------------------------------------
    def staged(request: Request) -> SessionInfo:
        """Сеанс любого этапа (страницы второго фактора и выход)."""
        info = sessions.resolve(request.cookies.get(cookie_name))
        if info is None:
            raise _LoginRequired()
        return info

    def current(info: Annotated[SessionInfo, Depends(staged)]) -> SessionInfo:
        """Полный сеанс: пароль и второй фактор пройдены."""
        if info.stage != "full":
            raise _StageRequired(info.stage)
        return info

    def admin_only(info: Annotated[SessionInfo, Depends(current)]) -> SessionInfo:
        if info.role != "admin":
            raise _RoleRequired()
        return info

    def check_origin(request: Request) -> None:
        expected = f"{request.url.scheme}://{request.headers.get('host', '')}"
        origin = request.headers.get("origin")
        if origin is None:
            referer = request.headers.get("referer", "")
            origin = referer[:len(expected)] if referer.startswith(expected) else referer
        if origin != expected:
            raise Forbidden("запрос с чужого источника отклонён")

    async def admin_post(request: Request,
                         info: Annotated[SessionInfo, Depends(admin_only)]) -> SessionInfo:
        """Изменяющий запрос администратора: Origin + CSRF-токен."""
        check_origin(request)
        form = await request.form()
        token = request.headers.get("X-CSRF-Token") or form.get("csrf_token")
        if not tokens_equal(token, info.csrf_token):
            raise Forbidden("неверный CSRF-токен")
        return info

    async def any_post(request: Request,
                       info: Annotated[SessionInfo, Depends(current)]) -> SessionInfo:
        """Изменяющий запрос любой роли (выход, смена своего пароля)."""
        check_origin(request)
        form = await request.form()
        token = request.headers.get("X-CSRF-Token") or form.get("csrf_token")
        if not tokens_equal(token, info.csrf_token):
            raise Forbidden("неверный CSRF-токен")
        return info

    async def staged_post(request: Request,
                          info: Annotated[SessionInfo, Depends(staged)]) -> SessionInfo:
        """Изменяющий запрос сеанса любого этапа: Origin + CSRF-токен."""
        check_origin(request)
        form = await request.form()
        token = request.headers.get("X-CSRF-Token") or form.get("csrf_token")
        if not tokens_equal(token, info.csrf_token):
            raise Forbidden("неверный CSRF-токен")
        return info

    Viewer = Annotated[SessionInfo, Depends(current)]
    Staged = Annotated[SessionInfo, Depends(staged)]
    StagedPost = Annotated[SessionInfo, Depends(staged_post)]
    Admin = Annotated[SessionInfo, Depends(admin_only)]
    AdminPost = Annotated[SessionInfo, Depends(admin_post)]
    AnyPost = Annotated[SessionInfo, Depends(any_post)]
    SidPath = Annotated[str, Path(max_length=200)]

    def log_admin(info: SessionInfo, kind: str, sid: Optional[str] = None,
                  station_id: Optional[str] = None, **details) -> None:
        audit.append(source="admin", kind=kind, actor=info.username, sid=sid,
                     station_id=station_id, details=details)

    def back(url: str) -> RedirectResponse:
        return RedirectResponse(url, status_code=303)

    def require_sid(sid: str) -> str:
        if not is_sid(sid):
            raise BadRequest("ожидается SID учётной записи (S-1-…)")
        return sid

    def require_station(station_id: str) -> str:
        if not is_station_id(station_id):
            raise BadRequest("недопустимый идентификатор станции")
        return station_id

    def check_password(password: str) -> None:
        if not cfg.password_min_length <= len(password) <= MAX_PASSWORD_LEN:
            raise BadRequest(f"пароль: от {cfg.password_min_length} символов")

    # ------------------------------------------------------------------
    # Вход и выход
    # ------------------------------------------------------------------
    @app.get("/login")
    def login_form(request: Request):
        return login_page(request)

    def login_page(request: Request, code: int = 200, error: Optional[str] = None):
        """Форма входа с предсеансовым CSRF-токеном (double-submit cookie)."""
        token = secrets.token_urlsafe(32)
        response = render(request, "login.html", None, code=code, error=error,
                          login_csrf=token)
        response.set_cookie(login_cookie_name, token, max_age=login_csrf_ttl_s,
                            httponly=True, secure=cfg.secure_cookies,
                            samesite="strict", path="/")
        return response

    def clear_login_cookie(response: RedirectResponse) -> None:
        response.set_cookie(login_cookie_name, "", max_age=0, expires=0,
                            httponly=True, secure=cfg.secure_cookies,
                            samesite="strict", path="/")

    @app.post("/login")
    def login(request: Request, username: Annotated[str, Form(max_length=64)],
              password: Annotated[str, Form(max_length=MAX_PASSWORD_LEN)],
              csrf_token: Annotated[Optional[str], Form(max_length=128)] = None):
        check_origin(request)
        if not tokens_equal(csrf_token, request.cookies.get(login_cookie_name)):
            return login_page(request, code=403,
                              error="Форма устарела. Обновите страницу и повторите вход.")
        client = request.client.host if request.client else "unknown"
        keys = throttle.keys(username, client)
        if throttle.locked(*keys):
            audit.append(source="admin", kind="admin_login_locked",
                         actor=username[:64] if USERNAME_RE.fullmatch(username) else None,
                         details={"client": client})
            return login_page(request, code=429,
                              error="Вход временно заблокирован. Повторите позже.")
        row = repos.admins.get(username) if USERNAME_RE.fullmatch(username) else None
        ok = hasher.verify(row["pw_hash"] if row else None, password)
        if not ok or not row["enabled"]:
            throttle.failure(*keys)
            audit.append(source="admin", kind="admin_login_failed",
                         actor=username if row else None, details={"client": client})
            return login_page(request, code=401,
                              error="Неверное имя пользователя или пароль.")
        if hasher.needs_rehash(row["pw_hash"]):
            repos.admins.set_hash(username, hasher.hash(password))
        sessions.purge()
        if row["totp_secret"] is not None:
            stage = "totp"
        elif cfg.totp_required:
            stage = "enroll"
        else:
            stage = "full"
        if stage == "full":
            throttle.success(*keys)
            audit.append(source="admin", kind="admin_login", actor=username,
                         details={"client": client, "mfa": "none"})
        else:
            audit.append(source="admin", kind="admin_password_ok", actor=username,
                         details={"client": client, "next": stage})
        return start_session(username, stage, STAGE_PAGES.get(stage, "/"))

    def start_session(username: str, stage: str, target: str,
                      replace: Optional[SessionInfo] = None) -> RedirectResponse:
        """Новый сеанс (новый токен); промежуточный сеанс удаляется."""
        if replace is not None:
            sessions.destroy(replace)
        token, _ = sessions.create(username, stage)
        response = back(target)
        response.set_cookie(cookie_name, token, httponly=True, secure=cfg.secure_cookies,
                            samesite="strict", path="/")
        clear_login_cookie(response)
        return response

    # ------------------------------------------------------------------
    # Второй фактор (TOTP)
    # ------------------------------------------------------------------
    def _open_secret(username: str, column: str) -> Optional[bytes]:
        row = repos.admins.get(username)
        sealed = row[column] if row is not None else None
        if sealed is None:
            return None
        try:
            return totp_sealer.open(sealed, "totp", username, column)
        except CryptoError as exc:
            raise ServerError("секрет TOTP повреждён — нужен сброс") from exc

    @app.get("/login/totp")
    def totp_form(request: Request, info: Staged):
        if info.stage == "full":
            return back("/")
        if info.stage != "totp":
            raise _StageRequired(info.stage)
        return render(request, "login_totp.html", info)

    @app.post("/login/totp")
    def totp_check(request: Request, info: StagedPost,
                   code: Annotated[str, Form(max_length=12)]):
        if info.stage != "totp":
            raise Forbidden("код не ожидается")
        client = request.client.host if request.client else "unknown"
        keys = throttle.keys(info.username, client)
        if throttle.locked(*keys):
            return render(request, "login_totp.html", info, code=429,
                          error="Вход временно заблокирован. Повторите позже.")
        secret = _open_secret(info.username, "totp_secret")
        row = repos.admins.get(info.username)
        step = totp.verify(secret, code, time.time(), row["totp_last_step"],
                           cfg.totp_window) if secret else None
        if step is None or not repos.admins.advance_totp_step(info.username, step):
            throttle.failure(*keys)
            audit.append(source="admin", kind="admin_totp_failed", actor=info.username,
                         details={"client": client})
            return render(request, "login_totp.html", info, code=401,
                          error="Неверный или уже использованный код.")
        throttle.success(*keys)
        audit.append(source="admin", kind="admin_login", actor=info.username,
                     details={"client": client, "mfa": "totp"})
        return start_session(info.username, "full", "/", replace=info)

    def _enroll_session(info: SessionInfo) -> None:
        if info.stage not in ("enroll", "full"):
            raise _StageRequired(info.stage)

    @app.get("/account/totp")
    def totp_page(request: Request, info: Staged):
        _enroll_session(info)
        row = repos.admins.get(info.username)
        if row["totp_secret"] is not None:
            return render(request, "totp.html", info, enrolled=row["totp_enrolled_at"])
        secret = _open_secret(info.username, "totp_pending")
        if secret is None:
            secret = totp.generate_secret()
            repos.admins.set_totp_pending(
                info.username, totp_sealer.seal(secret, "totp", info.username, "totp_pending"))
        key = totp.secret_base32(secret)
        return render(request, "totp.html", info, enrolled=None, issuer=cfg.totp_issuer,
                      username=info.username, key_groups=[key[i:i + 4] for i in range(0, len(key), 4)])

    @app.get("/account/totp/qr.svg")
    def totp_qr(info: Staged):
        _enroll_session(info)
        secret = _open_secret(info.username, "totp_pending")
        if secret is None:
            raise NotFound("нет ключа для подключения")
        uri = totp.provisioning_uri(secret, info.username, cfg.totp_issuer)
        return Response(totp.qr_svg(uri), media_type="image/svg+xml")

    @app.post("/account/totp/confirm")
    def totp_confirm(request: Request, info: StagedPost,
                     code: Annotated[str, Form(max_length=12)]):
        _enroll_session(info)
        secret = _open_secret(info.username, "totp_pending")
        if secret is None:
            raise Conflict("подключение TOTP не начато или уже выполнено")
        step = totp.verify(secret, code, time.time(), 0, cfg.totp_window)
        if step is None:
            audit.append(source="admin", kind="admin_totp_failed", actor=info.username,
                         details={"during": "enroll"})
            key = totp.secret_base32(secret)
            return render(request, "totp.html", info, code=401, enrolled=None,
                          issuer=cfg.totp_issuer, username=info.username, error="Неверный код. Проверьте время на телефоне.",
                          key_groups=[key[i:i + 4] for i in range(0, len(key), 4)])
        repos.admins.confirm_totp(
            info.username, totp_sealer.seal(secret, "totp", info.username, "totp_secret"), step)
        audit.append(source="admin", kind="admin_totp_enrolled", actor=info.username)
        if info.stage == "enroll":
            audit.append(source="admin", kind="admin_login", actor=info.username,
                         details={"mfa": "totp_enroll"})
        return start_session(info.username, "full", "/", replace=info)

    @app.post("/logout")
    def logout(request: Request, info: StagedPost):
        sessions.destroy(info)
        log_admin(info, "admin_logout")
        response = back("/login")
        response.delete_cookie(cookie_name, path="/", secure=cfg.secure_cookies,
                               httponly=True, samesite="strict")
        return response

    @app.get("/account")
    def account(request: Request, info: Viewer):
        return render(request, "account.html", info)

    @app.post("/account/password")
    def change_password(request: Request, info: AnyPost,
                        current_password: Annotated[str, Form(max_length=MAX_PASSWORD_LEN)],
                        new_password: Annotated[str, Form(max_length=MAX_PASSWORD_LEN)]):
        row = repos.admins.get(info.username)
        if not hasher.verify(row["pw_hash"], current_password):
            raise Forbidden("текущий пароль неверен")
        check_password(new_password)
        repos.admins.set_hash(info.username, hasher.hash(new_password))
        repos.sessions.delete_for_user(info.username)
        log_admin(info, "admin_password_changed")
        return back("/login")

    # ------------------------------------------------------------------
    # Обзор
    # ------------------------------------------------------------------
    @app.get("/")
    def dashboard(request: Request, info: Viewer):
        policy, _ = issuing.current_policy()
        return render(request, "dashboard.html", info,
                      stations=len(repos.stations.list()), users=len(repos.users.list()),
                      templates=repos.templates.summary(), policy=policy,
                      reenroll=repos.reenroll.list("pending"),
                      candidates=repos.candidates.pending(), events=audit.count())

    # ------------------------------------------------------------------
    # Пользователи
    # ------------------------------------------------------------------
    @app.get("/users")
    def users(request: Request, info: Admin):
        return render(request, "users.html", info, users=repos.users.list())

    @app.post("/users")
    def add_user(request: Request, info: AdminPost,
                 sid: Annotated[str, Form(max_length=200)],
                 display_name: Annotated[str, Form(max_length=128)] = ""):
        sid = require_sid(sid.strip())
        if repos.users.get(sid) is not None:
            raise Conflict("пользователь с таким SID уже есть")
        repos.users.add(sid, display_name.strip())
        log_admin(info, "user_added", sid=sid)
        return back(f"/users/{sid}")

    @app.get("/users/{sid}")
    def user_detail(request: Request, info: Admin, sid: SidPath):
        sid = require_sid(sid)
        user = repos.users.get(sid)
        if user is None:
            raise NotFound("пользователь не найден")
        bindings = []
        for b in repos.users.bindings(sid):
            modes = {m: repos.templates.latest(sid, b["station_id"], m) for m in MODES}
            bindings.append({"row": b, "modes": modes})
        return render(request, "user.html", info, user=user, bindings=bindings,
                      stations=repos.stations.list())

    @app.post("/users/{sid}/enabled")
    def user_enabled(request: Request, info: AdminPost, sid: SidPath,
                     value: Annotated[str, Form(pattern="^(0|1)$")]):
        sid = require_sid(sid)
        repos.users.set_enabled(sid, value == "1")
        log_admin(info, "user_enabled" if value == "1" else "user_disabled", sid=sid)
        return back(f"/users/{sid}")

    @app.post("/users/{sid}/adaptation")
    def user_adaptation(request: Request, info: AdminPost, sid: SidPath,
                        value: Annotated[str, Form(pattern="^(0|1)$")]):
        sid = require_sid(sid)
        repos.users.set_adaptation(sid, value == "1")
        log_admin(info, "user_adaptation", sid=sid, enabled=value == "1")
        return back(f"/users/{sid}")

    @app.post("/users/{sid}/bind")
    def user_bind(request: Request, info: AdminPost, sid: SidPath,
                  station_id: Annotated[str, Form(max_length=64)],
                  enroll_allowed: Annotated[str, Form(pattern="^(0|1)$")] = "1"):
        sid, station_id = require_sid(sid), require_station(station_id)
        if repos.users.get(sid) is None or repos.stations.get(station_id) is None:
            raise NotFound("пользователь или станция не найдены")
        repos.users.bind(sid, station_id, enroll_allowed == "1")
        log_admin(info, "user_bound", sid=sid, station_id=station_id,
                  enroll_allowed=enroll_allowed == "1")
        return back(f"/users/{sid}")

    @app.post("/users/{sid}/unbind")
    def user_unbind(request: Request, info: AdminPost, sid: SidPath,
                    station_id: Annotated[str, Form(max_length=64)]):
        sid, station_id = require_sid(sid), require_station(station_id)
        repos.users.unbind(sid, station_id)
        log_admin(info, "user_unbound", sid=sid, station_id=station_id)
        return back(f"/users/{sid}")

    @app.post("/users/{sid}/delete")
    def user_delete(request: Request, info: AdminPost, sid: SidPath,
                    confirm: Annotated[str, Form(max_length=200)]):
        sid = require_sid(sid)
        if confirm.strip() != sid:
            raise BadRequest("для удаления введите SID пользователя")
        repos.users.delete(sid)
        log_admin(info, "user_deleted", sid=sid)
        return back("/users")

    # ------------------------------------------------------------------
    # Станции
    # ------------------------------------------------------------------
    @app.get("/stations")
    def stations(request: Request, info: Admin):
        return render(request, "stations.html", info, stations=repos.stations.list())

    def _fingerprint(station_id: str, fingerprint: str, cert_pem: str) -> str:
        if cert_pem.strip():
            try:
                fp = fingerprint_pem(cert_pem.strip().encode("ascii"))
                cn, _ = certificate_identity(cert_pem.strip())
            except ValueError as exc:
                raise BadRequest("сертификат не разобран") from exc
            if cn != station_id:
                raise BadRequest("CN сертификата не совпадает с идентификатором станции")
            return fp
        fp = fingerprint.strip().lower().replace(":", "")
        if not FINGERPRINT_RE.fullmatch(fp):
            raise BadRequest("ожидается отпечаток SHA-256 (64 шестнадцатеричных символа)")
        return fp

    @app.post("/stations")
    def add_station(request: Request, info: AdminPost,
                    station_id: Annotated[str, Form(max_length=64)],
                    fingerprint: Annotated[str, Form(max_length=128)] = "",
                    cert_pem: Annotated[str, Form(max_length=8192)] = "",
                    description: Annotated[str, Form(max_length=200)] = ""):
        station_id = require_station(station_id.strip())
        fp = _fingerprint(station_id, fingerprint, cert_pem)
        if repos.stations.get(station_id) is not None:
            raise Conflict("станция уже зарегистрирована")
        repos.stations.add(station_id, fp, description.strip())
        log_admin(info, "station_added", station_id=station_id, fingerprint=fp)
        return back("/stations")

    @app.post("/stations/{station_id}/enabled")
    def station_enabled(request: Request, info: AdminPost,
                        station_id: Annotated[str, Path(max_length=64)],
                        value: Annotated[str, Form(pattern="^(0|1)$")]):
        station_id = require_station(station_id)
        repos.stations.set_enabled(station_id, value == "1")
        log_admin(info, "station_enabled" if value == "1" else "station_disabled",
                  station_id=station_id)
        return back("/stations")

    @app.post("/stations/{station_id}/certificate")
    def station_certificate(request: Request, info: AdminPost,
                            station_id: Annotated[str, Path(max_length=64)],
                            fingerprint: Annotated[str, Form(max_length=128)] = "",
                            cert_pem: Annotated[str, Form(max_length=8192)] = ""):
        station_id = require_station(station_id)
        if repos.stations.get(station_id) is None:
            raise NotFound("станция не найдена")
        fp = _fingerprint(station_id, fingerprint, cert_pem)
        repos.stations.set_certificate(station_id, fp)
        log_admin(info, "station_certificate", station_id=station_id, fingerprint=fp)
        return back("/stations")

    # ------------------------------------------------------------------
    # Политика
    # ------------------------------------------------------------------
    @app.get("/policy")
    def policy_page(request: Request, info: Admin):
        policy, _ = issuing.current_policy()
        return render(request, "policy.html", info, policy=policy,
                      form_fields=policy_form_fields(policy), methods=sorted(METHOD_NAMES),
                      history=repos.policies.history())

    @app.post("/policy")
    async def policy_issue(request: Request, info: AdminPost):
        policy, _ = issuing.current_policy()
        changes = parse_policy_form(await request.form(), policy)
        issuing.issue_policy(changes, info.username)
        return back("/policy")

    # ------------------------------------------------------------------
    # Шаблоны
    # ------------------------------------------------------------------
    @app.get("/templates/{sid}/{station_id}/{mode}")
    def template_history(request: Request, info: Admin, sid: SidPath,
                         station_id: Annotated[str, Path(max_length=64)],
                         mode: Annotated[str, Path(pattern="^(login|continuous)$")]):
        sid, station_id = require_sid(sid), require_station(station_id)
        return render(request, "template_history.html", info, sid=sid, station_id=station_id,
                      mode=mode, versions=repos.templates.versions(sid, station_id, mode))

    @app.post("/templates/{sid}/{station_id}/{mode}/reissue")
    def template_reissue(request: Request, info: AdminPost, sid: SidPath,
                         station_id: Annotated[str, Path(max_length=64)],
                         mode: Annotated[str, Path(pattern="^(login|continuous)$")],
                         version: Annotated[int, Form(ge=1)]):
        sid, station_id = require_sid(sid), require_station(station_id)
        issuing.reissue_template(sid, station_id, mode, version, info.username)
        return back(f"/templates/{sid}/{station_id}/{mode}")

    # ------------------------------------------------------------------
    # Повторная регистрация и кандидаты адаптации
    # ------------------------------------------------------------------
    @app.get("/requests")
    def requests_page(request: Request, info: Admin):
        return render(request, "requests.html", info, requests=repos.reenroll.list(),
                      candidates=repos.candidates.pending())

    @app.post("/requests/{req_id}/decision")
    def request_decision(request: Request, info: AdminPost,
                         req_id: Annotated[int, Path(ge=1)],
                         decision: Annotated[str, Form(pattern="^(approve|decline)$")]):
        issuing.decide_reenrollment(req_id, decision == "approve", info.username)
        return back("/requests")

    @app.post("/candidates/{cand_id}/decision")
    def candidate_decision(request: Request, info: AdminPost,
                           cand_id: Annotated[int, Path(ge=1)],
                           decision: Annotated[str, Form(pattern="^(approve|decline)$")]):
        adaptation.decide_candidate(cand_id, decision == "approve", info.username)
        return back("/requests")

    # ------------------------------------------------------------------
    # Журнал
    # ------------------------------------------------------------------
    def _audit_filters(source: str, kind: str, station_id: str, sid: str) -> dict:
        return {"source": source if source in ("station", "admin", "server") else None,
                "kind": kind[:64] or None, "station_id": station_id[:64] or None,
                "sid": sid[:200] or None}

    @app.get("/audit")
    def audit_page(request: Request, info: Viewer):
        return render(request, "audit.html", info, kinds=audit.distinct_kinds(),
                      stations=repos.stations.list(), checkpoint=audit.checkpoint(),
                      retention_days=ctx.config.audit_retention_days)

    @app.get("/audit/rows")
    def audit_rows(request: Request, info: Viewer,
                   source: Annotated[str, Query(max_length=16)] = "",
                   kind: Annotated[str, Query(max_length=64)] = "",
                   station_id: Annotated[str, Query(max_length=64)] = "",
                   sid: Annotated[str, Query(max_length=200)] = "",
                   page: Annotated[int, Query(ge=0, le=100000)] = 0):
        filters = _audit_filters(source, kind, station_id, sid)
        total = audit.count(filters)
        rows = audit.query(filters, limit=cfg.page_size, offset=page * cfg.page_size)
        return render(request, "audit_rows.html", info, rows=rows, total=total, page=page,
                      pages=max(1, -(-total // cfg.page_size)),
                      query={"source": source, "kind": kind, "station_id": station_id,
                             "sid": sid})

    @app.get("/audit/verify")
    def audit_verify(request: Request, info: Viewer):
        status = audit.verify_chain()
        tail = ctx.retention.check_tail()
        audit.append(source="admin", kind="audit_chain_verified", actor=info.username,
                     details={"ok": status.ok, "checked": status.checked,
                              "first_bad_seq": status.first_bad_seq, "reason": status.reason,
                              "tail_ok": tail.ok, "tail_reason": tail.reason})
        return render(request, "chain_status.html", info, chain=status, tail=tail)

    @app.post("/audit/purge")
    def audit_purge(request: Request, info: AdminPost):
        result = ctx.retention.purge(actor=info.username)
        return render(request, "message.html", info,
                      code=409 if result.refused else 200,
                      title="Очистка журнала по сроку хранения",
                      message=("Очистка отменена: нарушена целостность журнала."
                               if result.refused else
                               f"Удалено записей: {result.purged}"
                               + (f" (№ {result.first_seq}–{result.last_seq}), архив "
                                  f"{result.archive}." if result.purged else ".")))

    @app.post("/audit/anchor")
    def audit_anchor(request: Request, info: AdminPost):
        name = ctx.retention.anchor_head()
        log_admin(info, "audit_anchor", anchor=name)
        return render(request, "message.html", info, title="Конец журнала зафиксирован",
                      message=f"Контрольная точка: {name or 'журнал пуст'}.")

    # ------------------------------------------------------------------
    # Администраторы
    # ------------------------------------------------------------------
    @app.get("/admins")
    def admins_page(request: Request, info: Admin):
        return render(request, "admins.html", info, admins=repos.admins.list(), roles=ROLES)

    @app.post("/admins")
    def add_admin(request: Request, info: AdminPost,
                  username: Annotated[str, Form(max_length=64)],
                  role: Annotated[str, Form(pattern="^(admin|auditor)$")],
                  password: Annotated[str, Form(max_length=MAX_PASSWORD_LEN)]):
        if not USERNAME_RE.fullmatch(username):
            raise BadRequest("имя: 3–64 символа, латиница, цифры, . _ -")
        check_password(password)
        if repos.admins.get(username) is not None:
            raise Conflict("учётная запись уже есть")
        repos.admins.add(username, hasher.hash(password), role)
        log_admin(info, "admin_added", target=username, role=role)
        return back("/admins")

    @app.post("/admins/{username}/enabled")
    def admin_enabled(request: Request, info: AdminPost,
                      username: Annotated[str, Path(max_length=64)],
                      value: Annotated[str, Form(pattern="^(0|1)$")]):
        row = repos.admins.get(username) if USERNAME_RE.fullmatch(username) else None
        if row is None:
            raise NotFound("учётная запись не найдена")
        if value == "0":
            if username == info.username:
                raise Conflict("нельзя отключить собственную учётную запись")
            if row["role"] == "admin" and repos.admins.count_enabled_admins() <= 1:
                raise Conflict("должен остаться хотя бы один администратор")
        repos.admins.set_enabled(username, value == "1")
        if value == "0":
            repos.sessions.delete_for_user(username)
        log_admin(info, "admin_enabled" if value == "1" else "admin_disabled", target=username)
        return back("/admins")

    @app.post("/admins/{username}/totp/reset")
    def admin_totp_reset(request: Request, info: AdminPost,
                         username: Annotated[str, Path(max_length=64)]):
        """Сброс TOTP другого администратора (потерян телефон): при следующем
        входе он подключит TOTP заново. Свой TOTP так сбросить нельзя."""
        row = repos.admins.get(username) if USERNAME_RE.fullmatch(username) else None
        if row is None:
            raise NotFound("учётная запись не найдена")
        if username == info.username:
            raise Conflict("собственный TOTP сбрасывает другой администратор")
        repos.admins.reset_totp(username)
        repos.sessions.delete_for_user(username)
        log_admin(info, "admin_totp_reset", target=username)
        return back("/admins")

    return app
