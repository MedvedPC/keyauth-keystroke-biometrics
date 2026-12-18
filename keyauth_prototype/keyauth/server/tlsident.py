"""TLS с взаимной аутентификацией для API станций.

Сервер принимает соединения только с сертификатом клиента, выпущенным CA
стенда (ssl.CERT_REQUIRED), TLS не ниже 1.2. Идентификатор станции — CN
сертификата; дополнительно отпечаток SHA-256 сертификата сверяется
с зарегистрированным в БД: так администратор отзывает станцию из панели
без списков отзыва (CRL).

uvicorn не передаёт сертификат клиента приложению, поэтому используется
класс протокола PeerCertH11Protocol: при установлении соединения он берёт
сертификат из TLS-сессии и для каждого запроса кладёт его в стандартное
расширение ASGI scope["extensions"]["tls"]["client_cert_chain"] (PEM).
Приложение (keyauth.server.api) читает сертификат только оттуда, а не из
заголовков, которые клиент мог бы подделать.
"""
from __future__ import annotations

import hashlib
import ssl
from typing import Any, Optional

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from uvicorn.protocols.http.h11_impl import H11Protocol

from ..model.ids import is_station_id


def make_server_ssl_context(cert_file: str, key_file: str, client_ca_file: Optional[str],
                            key_password: Optional[str] = None) -> ssl.SSLContext:
    """Контекст TLS сервера; при client_ca_file — обязательный сертификат клиента."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_file, key_file,
                        password=(lambda: key_password) if key_password else None)
    if client_ca_file:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=client_ca_file)
    return ctx


class PeerCertH11Protocol(H11Protocol):
    """Протокол HTTP/1.1 uvicorn, передающий сертификат клиента в scope."""

    def connection_made(self, transport: Any) -> None:  # type: ignore[override]
        super().connection_made(transport)
        ssl_object = transport.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object is not None else None
        chain = [ssl.DER_cert_to_PEM_cert(der)] if der else []
        inner = self.app

        async def app_with_cert(scope, receive, send):
            if scope.get("type") == "http":
                extensions = dict(scope.get("extensions") or {})
                extensions["tls"] = {"client_cert_chain": list(chain)}
                scope = dict(scope, extensions=extensions)
            await inner(scope, receive, send)

        self.app = app_with_cert


def certificate_identity(pem: str) -> tuple[str, str]:
    """(CN, отпечаток SHA-256 в hex) сертификата клиента; ValueError при
    неверном сертификате или недопустимом CN."""
    cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(names) != 1 or not isinstance(names[0].value, str):
        raise ValueError("сертификат: ожидается ровно один CN")
    cn = names[0].value
    if not is_station_id(cn):
        raise ValueError("сертификат: CN не является идентификатором станции")
    return cn, hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()


def fingerprint_pem(pem: bytes) -> str:
    """Отпечаток SHA-256 сертификата (для регистрации станции в панели)."""
    cert = x509.load_pem_x509_certificate(pem)
    return hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()


def peer_certificate(scope: dict) -> Optional[str]:
    """PEM сертификата клиента из расширения ASGI TLS или None."""
    tls = (scope.get("extensions") or {}).get("tls") or {}
    chain = tls.get("client_cert_chain") or []
    return chain[0] if chain else None
