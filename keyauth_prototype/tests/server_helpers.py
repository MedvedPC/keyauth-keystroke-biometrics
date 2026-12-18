"""Общие средства тестов сервера (инкремент 4): контекст в памяти, тестовый
транспорт станции поверх TestClient, синтетические векторы."""
from __future__ import annotations

from typing import Optional

import numpy as np
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("cryptography")

from fastapi import Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from keyauth.config import Config, ServerLinkConfig  # noqa: E402
from keyauth.crypto.aes_gcm import AesGcmCipher  # noqa: E402
from keyauth.crypto.ed25519 import Ed25519Verifier  # noqa: E402
from keyauth.platform_.fakes import IdentityKeyStore  # noqa: E402
from keyauth.scoring import BuildConfig  # noqa: E402
from keyauth.server.api import create_station_app  # noqa: E402
from keyauth.server.config import AdaptConfig, PanelConfig, ServerConfig  # noqa: E402
from keyauth.server.context import ServerContext  # noqa: E402
from keyauth.server.db import Database  # noqa: E402
from keyauth.server.keys import Keyring  # noqa: E402
from keyauth.service import DictByteStore, InMemoryAuditLog, StationCache  # noqa: E402
from keyauth.service.transport import JsonApiTransport, ServerUnavailable  # noqa: E402

from synthetic import LIGHT_METHODS, login_vectors, windows  # noqa: E402

SID_A = "S-1-5-21-1111111111-2222222222-3333333333-1001"
SID_B = "S-1-5-21-1111111111-2222222222-3333333333-1002"


def server_config(totp_required: bool = False, archive_dir: str = "audit_archive",
                  **adapt) -> ServerConfig:
    adapt_cfg = {"min_new": 5, "min_interval_s": 0, **adapt}
    return ServerConfig(build=BuildConfig(methods=LIGHT_METHODS),
                        adapt=AdaptConfig(**adapt_cfg), audit_archive_dir=archive_dir,
                        panel=PanelConfig(secure_cookies=False, scrypt_n=2 ** 14,
                                          login_max_failures=3, login_lock_base_s=60,
                                          totp_required=totp_required))


def make_ctx(db_path: str = ":memory:", totp_required: bool = False,
             archive_dir: str = "audit_archive", **adapt) -> ServerContext:
    """Контекст сервера в памяти. TOTP по умолчанию выключен (его проверяет
    test_server_totp.py); archive_dir для тестов срока хранения — tmp_path."""
    return ServerContext.create(server_config(totp_required, archive_dir, **adapt),
                                Keyring.generate(), Database(db_path))


def provision(ctx: ServerContext, station: str = "ws1", sid: str = SID_A,
              fingerprint: str = "ab" * 32) -> None:
    """Станция, пользователь и привязка с разрешённой первой регистрацией."""
    if ctx.repos.stations.get(station) is None:
        ctx.repos.stations.add(station, fingerprint)
    if ctx.repos.users.get(sid) is None:
        ctx.repos.users.add(sid, "user")
    ctx.repos.users.bind(sid, station, True)


def as_json_windows(ws: list[dict]) -> list[dict]:
    return [{k: [float(v[0]), int(v[1])] for k, v in w.items()} for w in ws]


def login_samples(rng, profile, n=12) -> list[list[float]]:
    return login_vectors(rng, profile, n).tolist()


def window_samples(rng, profile, n=50) -> list[dict]:
    return as_json_windows(windows(rng, profile, n))


class TestClientTransport(JsonApiTransport):
    """Транспорт станции поверх TestClient: идентичность станции задаётся
    подменой зависимости (в реальной работе — сертификат mTLS)."""

    __test__ = False

    def __init__(self, client: TestClient, station: str) -> None:
        self._client = client
        self._station = station
        self.down = False

    def _request(self, method: str, path: str, body: Optional[dict] = None):
        if self.down:
            raise ServerUnavailable("сервер выключен (тест)")
        resp = self._client.request(method, path, json=body,
                                    headers={"X-Test-Station": self._station})
        data = resp.json() if resp.content else None
        return resp.status_code, data if isinstance(data, dict) else None


def station_client(ctx: ServerContext) -> TestClient:
    """TestClient API станций; станция берётся из заголовка X-Test-Station."""
    app = create_station_app(ctx)

    def test_identity(request: Request) -> str:
        return request.headers["X-Test-Station"]

    app.dependency_overrides[app.state.station_identity] = test_identity
    return TestClient(app)


def station_cache(ctx: ServerContext, sid: str = SID_A, station: str = "ws1",
                  store: Optional[DictByteStore] = None, audit=None) -> StationCache:
    return StationCache(store or DictByteStore(), AesGcmCipher(), IdentityKeyStore(),
                        Ed25519Verifier(), ctx.keys.public_key(), user_id=sid,
                        station_id=station, audit=audit or InMemoryAuditLog())


def station_config() -> Config:
    return Config(server=ServerLinkConfig(outbox_max_events=50, audit_batch_max=20))


def rng(seed: int) -> np.random.Generator:
    return np.random.default_rng(seed)
