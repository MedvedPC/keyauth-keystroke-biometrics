"""Общие фикстуры: конфигурация с короткими длительностями, фейки платформы, ключи."""
from __future__ import annotations

import base64
import datetime as dt
from pathlib import Path

import pytest

from keycollect.config import CollectConfig
from keycollect.consent import load_consent
from keycollect.crypto import x25519_generate
from keycollect.flow import CollectFlow
from keycollect.lab.config import LabConfig
from keycollect.lab.keys import create_keyring
from keycollect.platform_.fakes import FakeClock, FakeKeyProtector, FakeKeySource, FakeLayoutProbe
from keycollect.platform_.select import Platform
from keycollect.texts import load_texts

PASS = "test-passphrase-123"
NOW = dt.datetime(2026, 10, 12, 10, 0, tzinfo=dt.timezone(dt.timedelta(hours=3)))


class Clock:
    """Настенные часы теста (для дат сессий и срока хранения)."""

    def __init__(self, now: dt.datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> dt.datetime:
        return self.now


@pytest.fixture
def texts():
    return load_texts()


@pytest.fixture
def lab_keys(tmp_path: Path):
    return create_keyring(tmp_path / "lab" / "keyring.json", PASS, 2 ** 14, 8, 1)


@pytest.fixture
def cfg(lab_keys) -> CollectConfig:
    return CollectConfig(lab_public_key=lab_keys.public_b64, copy_duration_s=60,
                         copy_grace_s=30, read_min_s=5, read_max_s=10,
                         retell_duration_s=60, retell_grace_s=20, flush_interval_s=1.0,
                         flush_max_events=16, min_paragraph_fraction=0.1)


@pytest.fixture
def lab_cfg() -> LabConfig:
    return LabConfig(scrypt_n=2 ** 14)


@pytest.fixture
def fake_platform(tmp_path: Path):
    clock = FakeClock()
    sources: list[FakeKeySource] = []

    def factory():
        src = FakeKeySource()
        sources.append(src)
        return src
    plat = Platform("fake", clock, factory, FakeLayoutProbe(), FakeKeyProtector(),
                    tmp_path / "participant")
    plat.sources = sources          # type: ignore[attr-defined]
    return plat


@pytest.fixture
def wall():
    return Clock()


@pytest.fixture
def flow(cfg, texts, fake_platform, wall):
    _, sha = load_consent()
    return CollectFlow(cfg, texts, fake_platform, sha, now=wall)


@pytest.fixture
def other_pub() -> str:
    return base64.b64encode(x25519_generate()[1]).decode()
