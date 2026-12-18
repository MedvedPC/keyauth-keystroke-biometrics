"""Защита веб-панели: пароли, сеансы, CSRF, ограничение попыток входа.

Пароли администраторов — scrypt (библиотека cryptography, без новых
зависимостей): строка вида scrypt$n$r$p$соль$хеш, соль 16 случайных байт,
сравнение — постоянного времени. Для несуществующего имени выполняется
фиктивная проверка с тем же временем, чтобы время ответа не выдавало,
существует ли учётная запись.

Сеанс — случайный токен 256 бит в cookie (HttpOnly, Secure, SameSite=Strict);
в БД хранится только его хеш SHA-256, поэтому утечка БД не даёт войти
чужим сеансом. Сеанс завершается по тайм-ауту бездействия и по абсолютному
сроку; при смене пароля и отключении администратора удаляются все его сеансы.

CSRF — синхронизирующий токен, выдаваемый на сеанс: передаётся в скрытом
поле форм и в заголовке X-CSRF-Token запросов HTMX, сравнивается за
постоянное время; дополнительно все изменяющие запросы проверяются по
заголовку Origin (или Referer).

Вход двухэтапный (инкремент 5): после верного пароля создаётся сеанс этапа
totp (нужен код) или enroll (нужно подключить TOTP); он действует не дольше
totp_stage_ttl_s и открывает только страницу своего этапа. После верного кода
выдаётся новый сеанс этапа full (токен меняется — защита от фиксации сеанса),
промежуточный удаляется.

Ограничение попыток входа: отдельные счётчики по имени и по адресу клиента;
после login_max_failures неудач — блокировка на login_lock_base_s, далее
вдвое дольше за каждую следующую неудачу, но не более login_lock_max_s.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Optional

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from ..config import PanelConfig
from ..repo import Repositories


class PasswordHasher:
    def __init__(self, n: int, r: int, p: int) -> None:
        self._n, self._r, self._p = n, r, p
        self._dummy = self.hash(secrets.token_urlsafe(16))

    def hash(self, password: str) -> str:
        salt = secrets.token_bytes(16)
        digest = Scrypt(salt=salt, length=32, n=self._n, r=self._r, p=self._p) \
            .derive(password.encode("utf-8"))
        return "$".join(["scrypt", str(self._n), str(self._r), str(self._p),
                         base64.b64encode(salt).decode(), base64.b64encode(digest).decode()])

    def verify(self, stored: Optional[str], password: str) -> bool:
        """Проверка пароля; для None — фиктивная проверка того же объёма."""
        target = stored or self._dummy
        try:
            scheme, n, r, p, salt_b64, digest_b64 = target.split("$")
            if scheme != "scrypt":
                return False
            salt = base64.b64decode(salt_b64, validate=True)
            digest = base64.b64decode(digest_b64, validate=True)
            Scrypt(salt=salt, length=len(digest), n=int(n), r=int(r), p=int(p)) \
                .verify(password.encode("utf-8"), digest)
        except (ValueError, binascii.Error, InvalidKey):
            return False
        return stored is not None

    def needs_rehash(self, stored: str) -> bool:
        parts = stored.split("$")
        return len(parts) != 6 or parts[1:4] != [str(self._n), str(self._r), str(self._p)]


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def tokens_equal(a: Optional[str], b: Optional[str]) -> bool:
    return bool(a) and bool(b) and hmac.compare_digest(str(a), str(b))


STAGES = ("full", "totp", "enroll")


@dataclass(frozen=True)
class SessionInfo:
    username: str
    role: str
    csrf_token: str
    token_hash: str
    stage: str = "full"


class SessionManager:
    def __init__(self, repos: Repositories, cfg: PanelConfig) -> None:
        self._r = repos
        self._cfg = cfg

    def create(self, username: str, stage: str = "full") -> tuple[str, str]:
        """Новый сеанс: (токен для cookie, CSRF-токен)."""
        if stage not in STAGES:
            raise ValueError("неизвестный этап сеанса")
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        self._r.sessions.create(token_hash(token), username, csrf, stage)
        return token, csrf

    def resolve(self, token: Optional[str]) -> Optional[SessionInfo]:
        """Действующий сеанс по токену cookie или None (просроченный удаляется)."""
        if not token or len(token) > 128:
            return None
        th = token_hash(token)
        row = self._r.sessions.get(th)
        if row is None:
            return None
        now = time.time()
        max_age = (self._cfg.session_max_s if row["stage"] == "full"
                   else self._cfg.totp_stage_ttl_s)
        if (now - row["last_seen"] > self._cfg.session_idle_s
                or now - row["created_at"] > max_age):
            self._r.sessions.delete(th)
            return None
        admin = self._r.admins.get(row["username"])
        if admin is None or not admin["enabled"]:
            self._r.sessions.delete(th)
            return None
        self._r.sessions.touch(th)
        return SessionInfo(admin["username"], admin["role"], row["csrf_token"], th, row["stage"])

    def destroy(self, info: SessionInfo) -> None:
        self._r.sessions.delete(info.token_hash)

    def purge(self) -> None:
        now = time.time()
        self._r.sessions.purge(now - self._cfg.session_idle_s, now - self._cfg.session_max_s)


class LoginThrottle:
    def __init__(self, repos: Repositories, cfg: PanelConfig) -> None:
        self._r = repos
        self._cfg = cfg

    @staticmethod
    def keys(username: str, client_ip: str) -> tuple[str, str]:
        return f"user:{username.lower()[:64]}", f"ip:{client_ip[:64]}"

    def locked(self, *keys: str) -> bool:
        now = time.time()
        for key in keys:
            row = self._r.throttle.get(key)
            if row is not None and row["locked_until"] > now:
                return True
        return False

    def failure(self, *keys: str) -> None:
        now = time.time()
        for key in keys:
            row = self._r.throttle.get(key)
            failures = (row["failures"] if row else 0) + 1
            locked_until = row["locked_until"] if row else 0.0
            if failures >= self._cfg.login_max_failures:
                extra = failures - self._cfg.login_max_failures
                lock = min(self._cfg.login_lock_base_s * (2 ** min(extra, 20)),
                           self._cfg.login_lock_max_s)
                locked_until = now + lock
            self._r.throttle.save(key, failures, locked_until)

    def success(self, *keys: str) -> None:
        for key in keys:
            self._r.throttle.reset(key)
