"""Сборка компонентов сервера управления в единый контекст.

ServerContext открывает БД, связку ключей и создаёт журнал, сервисы выпуска
и адаптации, механизм срока хранения журнала. Его используют оба приложения (API станций и веб-панель) и
утилита командной строки.
"""
from __future__ import annotations

from dataclasses import dataclass

from .adaptation import AdaptationService
from .auditlog import ServerAuditLog
from .config import ServerConfig
from .db import Database
from .issuing import IssuingService
from .keys import KeyProvider, Keyring
from .repo import Repositories
from .retention import LogRetention
from .sealing import Sealer


@dataclass
class ServerContext:
    config: ServerConfig
    keys: KeyProvider
    db: Database
    repos: Repositories
    audit: ServerAuditLog
    issuing: IssuingService
    adaptation: AdaptationService
    retention: LogRetention

    @classmethod
    def create(cls, config: ServerConfig, keys: KeyProvider, db: Database) -> "ServerContext":
        repos = Repositories(db)
        audit = ServerAuditLog(db, keys.subkey("log-enc"), keys.subkey("log-mac"),
                               max_fields=config.api.audit_fields_max,
                               max_len=config.api.audit_value_max_len,
                               public_key=keys.public_key())
        issuing = IssuingService(repos, keys, config, audit)
        adaptation = AdaptationService(repos, issuing, config, audit,
                                       Sealer(keys.subkey("template")))
        retention = LogRetention(db, audit, keys, config.audit_archive_dir,
                                 config.audit_retention_days)
        ctx = cls(config, keys, db, repos, audit, issuing, adaptation, retention)
        issuing.ensure_policy()
        return ctx

    @classmethod
    def open(cls, config: ServerConfig, passphrase: str) -> "ServerContext":
        """Открывает БД и связку ключей по путям из конфигурации."""
        keys = Keyring.load(config.keyring_path, passphrase)
        return cls.create(config, keys, Database(config.db_path))
