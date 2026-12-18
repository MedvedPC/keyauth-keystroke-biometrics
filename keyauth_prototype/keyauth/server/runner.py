"""Запуск приложений сервера под uvicorn.

API станций и веб-панель — два отдельных приложения на разных портах
(по умолчанию оба слушают 127.0.0.1). API требует сертификат клиента и
использует PeerCertH11Protocol; панель — обычный TLS сервера, вход по паролю
администратора. Контекст TLS строится явно (TLS не ниже 1.2) и передаётся
uvicorn через ssl_context_factory. Заголовки прокси не доверяются
(proxy_headers=False), заголовок Server не отправляется.
"""
from __future__ import annotations

import os
import ssl

import uvicorn

from .config import TlsEndpoint
from .tlsident import PeerCertH11Protocol, make_server_ssl_context


def build_uvicorn_config(app, endpoint: TlsEndpoint, ssl_context: ssl.SSLContext,
                         mutual_tls: bool) -> uvicorn.Config:
    return uvicorn.Config(
        app, host=endpoint.host, port=endpoint.port,
        http=PeerCertH11Protocol if mutual_tls else "h11",
        ssl_context_factory=lambda _cfg, _default: ssl_context,
        proxy_headers=False, server_header=False, log_level="warning",
        access_log=False, lifespan="off")


def endpoint_ssl_context(endpoint: TlsEndpoint, client_ca_file: str | None) -> ssl.SSLContext:
    if not endpoint.cert_file or not endpoint.key_file:
        raise ValueError("не заданы сертификат и ключ TLS сервера")
    password = os.environ.get(endpoint.key_password_env) if endpoint.key_password_env else None
    return make_server_ssl_context(endpoint.cert_file, endpoint.key_file, client_ca_file,
                                   password)


def serve(app, endpoint: TlsEndpoint, client_ca_file: str | None) -> None:
    """Запускает приложение; client_ca_file задан — взаимная аутентификация."""
    ctx = endpoint_ssl_context(endpoint, client_ca_file)
    uvicorn.Server(build_uvicorn_config(app, endpoint, ctx, bool(client_ca_file))).run()
