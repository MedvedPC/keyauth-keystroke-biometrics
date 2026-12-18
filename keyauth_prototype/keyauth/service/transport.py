"""Связь службы станции с сервером управления.

ServerTransport — абстрактный интерфейс запросов к API сервера
(/api/v1, keyauth.server.api); HttpsTransport — реализация на стандартных
http.client и ssl, без сторонних зависимостей на станции. Канал — TLS
не ниже 1.2 с взаимной аутентификацией: станция проверяет сертификат сервера
по CA стенда и имени узла и предъявляет собственный сертификат (CN —
идентификатор станции). Закрытый ключ станции хранится зашифрованным PEM,
пароль к нему — блоком, защищённым DPAPI (SecureKeyStore).

Ошибки: ServerUnavailable — сеть, TLS, тайм-аут, ответ 5xx или слишком
большой ответ (служба продолжает работу по кэшу); ServerRejected — ответ 4xx
(запрос отклонён сервером: нет прав, нет шаблона, устаревшая версия).
Сообщения ошибок не содержат тел запросов.
"""
from __future__ import annotations

import base64
import binascii
import http.client
import json
import ssl
from abc import ABC, abstractmethod
from typing import Optional
from urllib.parse import quote, urlencode

from ..config import ServerLinkConfig
from ..crypto.interface import SecureKeyStore
from ..model.ids import require_sid

API_PREFIX = "/api/v1"
MODES = ("login", "continuous")


class ServerUnavailable(Exception):
    """Сервер недоступен (сеть, TLS, тайм-аут, 5xx)."""


class ServerRejected(Exception):
    """Сервер отклонил запрос (4xx)."""

    def __init__(self, status: int, message: str = "") -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class ServerTransport(ABC):
    @abstractmethod
    def get_policy(self, have: Optional[int]) -> Optional[bytes]:
        """Подписанная политика новее have; None — новее нет."""

    @abstractmethod
    def get_template(self, sid: str, mode: str, have: Optional[int]) -> Optional[bytes]:
        """Подписанный шаблон новее have; None — новее нет. 404 -> ServerRejected."""

    @abstractmethod
    def enroll_login(self, sid: str, vectors: list[list[float]]) -> bytes:
        """Эталонные векторы пароля -> подписанный шаблон входа."""

    @abstractmethod
    def enroll_continuous(self, sid: str, windows: list[dict]) -> bytes:
        """Окна периода обучения -> подписанный шаблон непрерывного режима."""

    @abstractmethod
    def request_reenrollment(self, sid: str, mode: str) -> int:
        """Запрос повторной регистрации; возвращает его номер."""

    @abstractmethod
    def reenrollment_status(self, sid: str, request_id: int) -> str:
        """Статус запроса: pending, approved, declined, used, expired."""

    @abstractmethod
    def submit_adaptation(self, sid: str, mode: str, template_version: int,
                          items: list) -> dict:
        """Пакет векторов успешных проверок; ответ — итог обработки сервером."""

    @abstractmethod
    def send_audit(self, events: list[dict]) -> int:
        """Пакет событий аудита; возвращает номер, до которого приём подтверждён."""


def _user_path(sid: str, *parts: str) -> str:
    require_sid("sid", sid)
    return "/".join([API_PREFIX, "users", quote(sid, safe=""), *parts])


def _check_mode(mode: str) -> None:
    if mode not in MODES:
        raise ValueError("mode: ожидается login или continuous")


def decode_artifact(data: Optional[dict]) -> bytes:
    """Извлекает подписанный артефакт из ответа {"version", "artifact": base64}."""
    if not isinstance(data, dict) or not isinstance(data.get("artifact"), str):
        raise ServerRejected(200, "ответ сервера без артефакта")
    try:
        return base64.b64decode(data["artifact"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ServerRejected(200, "артефакт не в формате base64") from exc


class JsonApiTransport(ServerTransport):
    """Общая логика API поверх абстрактного запроса _request (HTTPS или тестовый)."""

    @abstractmethod
    def _request(self, method: str, path: str,
                 body: Optional[dict] = None) -> tuple[int, Optional[dict]]: ...

    def _call(self, method: str, path: str, body: Optional[dict] = None,
              ok: tuple[int, ...] = (200,)) -> tuple[int, Optional[dict]]:
        status, data = self._request(method, path, body)
        if status >= 500:
            raise ServerUnavailable(f"HTTP {status}")
        if status not in ok:
            detail = data.get("detail") if isinstance(data, dict) else ""
            raise ServerRejected(status, str(detail)[:200])
        return status, data

    @staticmethod
    def _query(have: Optional[int]) -> str:
        return "" if have is None else "?" + urlencode({"have": int(have)})

    def get_policy(self, have: Optional[int]) -> Optional[bytes]:
        status, data = self._call("GET", f"{API_PREFIX}/policy{self._query(have)}",
                                  ok=(200, 304))
        return None if status == 304 else decode_artifact(data)

    def get_template(self, sid: str, mode: str, have: Optional[int]) -> Optional[bytes]:
        _check_mode(mode)
        status, data = self._call("GET", _user_path(sid, "templates", mode) + self._query(have),
                                  ok=(200, 304))
        return None if status == 304 else decode_artifact(data)

    def enroll_login(self, sid: str, vectors: list[list[float]]) -> bytes:
        _, data = self._call("POST", _user_path(sid, "enrollment", "login"),
                             {"vectors": vectors}, ok=(201,))
        return decode_artifact(data)

    def enroll_continuous(self, sid: str, windows: list[dict]) -> bytes:
        _, data = self._call("POST", _user_path(sid, "enrollment", "continuous"),
                             {"windows": windows}, ok=(201,))
        return decode_artifact(data)

    def request_reenrollment(self, sid: str, mode: str) -> int:
        _check_mode(mode)
        _, data = self._call("POST", _user_path(sid, "reenrollment-requests"),
                             {"mode": mode}, ok=(201,))
        if not isinstance(data, dict) or not isinstance(data.get("id"), int):
            raise ServerRejected(201, "ответ без номера запроса")
        return data["id"]

    def reenrollment_status(self, sid: str, request_id: int) -> str:
        _, data = self._call("GET", _user_path(sid, "reenrollment-requests", str(int(request_id))))
        if not isinstance(data, dict) or not isinstance(data.get("status"), str):
            raise ServerRejected(200, "ответ без статуса")
        return data["status"]

    def submit_adaptation(self, sid: str, mode: str, template_version: int,
                          items: list) -> dict:
        _check_mode(mode)
        _, data = self._call("POST", _user_path(sid, "adaptation", mode),
                             {"template_version": int(template_version), "items": items})
        return data if isinstance(data, dict) else {}

    def send_audit(self, events: list[dict]) -> int:
        _, data = self._call("POST", f"{API_PREFIX}/audit", {"events": events})
        if not isinstance(data, dict) or not isinstance(data.get("acked_up_to"), int):
            raise ServerRejected(200, "ответ без подтверждения")
        return data["acked_up_to"]


def make_client_ssl_context(link: ServerLinkConfig,
                            key_password: Optional[bytes]) -> ssl.SSLContext:
    """Контекст TLS станции: проверка сервера по CA стенда и имени узла,
    TLS не ниже 1.2, сертификат и ключ станции для взаимной аутентификации."""
    if not (link.ca_file and link.cert_file and link.key_file):
        raise ValueError("server: не заданы ca_file, cert_file или key_file")
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=link.ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(link.cert_file, link.key_file,
                        password=(lambda: key_password) if key_password else None)
    return ctx


def load_key_password(link: ServerLinkConfig, keystore: SecureKeyStore) -> Optional[bytes]:
    """Пароль закрытого ключа станции из блока, защищённого DPAPI."""
    if not link.key_password_file:
        return None
    with open(link.key_password_file, "rb") as fh:
        return keystore.unprotect(fh.read())


class HttpsTransport(JsonApiTransport):
    def __init__(self, link: ServerLinkConfig, context: ssl.SSLContext) -> None:
        self._link = link
        self._ctx = context

    def _request(self, method: str, path: str,
                 body: Optional[dict] = None) -> tuple[int, Optional[dict]]:
        headers = {"Accept": "application/json"}
        payload = None
        if body is not None:
            payload = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPSConnection(self._link.host, self._link.port,
                                           context=self._ctx, timeout=self._link.timeout_s)
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(self._link.max_response_bytes + 1)
            status = resp.status
        except (OSError, http.client.HTTPException) as exc:   # ssl.SSLError — подкласс OSError
            raise ServerUnavailable(type(exc).__name__) from exc
        finally:
            conn.close()
        if len(raw) > self._link.max_response_bytes:
            raise ServerUnavailable("ответ сервера превышает допустимый размер")
        if not raw:
            return status, None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            if status >= 500:
                return status, None
            raise ServerRejected(status, "ответ сервера не JSON") from exc
        return status, data if isinstance(data, dict) else None
