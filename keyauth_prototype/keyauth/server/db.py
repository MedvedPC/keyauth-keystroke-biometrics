"""База данных сервера управления (SQLite, стандартный модуль sqlite3).

Все запросы — параметризованные (заполнители «?»); имена таблиц и столбцов
в запросах только постоянные. Схема версионируется PRAGMA user_version:
миграции — последовательные списки операторов MIGRATIONS, применяемые при
открытии БД; последний оператор миграции N — «PRAGMA user_version = N»
(PRAGMA не принимает параметров, поэтому значение записано литералом). Файл БД создаётся с правами 0600; режим журнала WAL, внешние
ключи включены.

Миграция 2 (инкремент 5) добавляет контрольную точку журнала (срок хранения)
и столбцы TOTP администраторов, а у сеансов панели — этап входа (stage).

Защита хранимых данных — на уровне приложения (keyauth.server.sealing):
шаблоны и векторы признаков хранятся зашифрованными AES-256-GCM, журнал —
с зашифрованными деталями и цепочкой HMAC (keyauth.server.auditlog).
Политики не секретны и хранятся подписанными артефактами.

Соединение одно на процесс и защищено блокировкой: FastAPI выполняет
синхронные обработчики в пуле потоков. Изменяющие операции выполняются
в транзакции BEGIN IMMEDIATE (tx), которая сериализует выдачу номеров
версий и записей журнала.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Iterator, Optional, Sequence

MIGRATIONS: list[list[str]] = [
    # --- версия 1 ---
    [
        """CREATE TABLE stations (
            station_id   TEXT PRIMARY KEY,
            cert_sha256  TEXT NOT NULL,
            enabled      INTEGER NOT NULL DEFAULT 1,
            description  TEXT NOT NULL DEFAULT '',
            last_audit_seq INTEGER NOT NULL DEFAULT 0,
            created_at   REAL NOT NULL
        )""",
        """CREATE TABLE users (
            sid          TEXT PRIMARY KEY,
            display_name TEXT NOT NULL DEFAULT '',
            enabled      INTEGER NOT NULL DEFAULT 1,
            adaptation_enabled INTEGER NOT NULL DEFAULT 1,
            created_at   REAL NOT NULL
        )""",
        """CREATE TABLE user_stations (
            sid          TEXT NOT NULL REFERENCES users(sid) ON DELETE CASCADE,
            station_id   TEXT NOT NULL REFERENCES stations(station_id) ON DELETE CASCADE,
            enroll_allowed INTEGER NOT NULL DEFAULT 1,
            created_at   REAL NOT NULL,
            PRIMARY KEY (sid, station_id)
        )""",
        """CREATE TABLE templates (
            sid          TEXT NOT NULL,
            station_id   TEXT NOT NULL,
            mode         TEXT NOT NULL CHECK (mode IN ('login', 'continuous')),
            version      INTEGER NOT NULL CHECK (version >= 1),
            source       TEXT NOT NULL CHECK (source IN ('enrollment', 'adaptation', 'reissue')),
            parent_version INTEGER,
            created_at   REAL NOT NULL,
            created_by   TEXT NOT NULL DEFAULT '',
            sealed       BLOB NOT NULL,
            PRIMARY KEY (sid, station_id, mode, version)
        )""",
        """CREATE TABLE adaptation_candidates (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            sid          TEXT NOT NULL,
            station_id   TEXT NOT NULL,
            mode         TEXT NOT NULL,
            parent_version INTEGER NOT NULL,
            drift        REAL NOT NULL,
            status       TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'declined')),
            created_at   REAL NOT NULL,
            decided_at   REAL,
            decided_by   TEXT,
            rid          TEXT NOT NULL UNIQUE,
            sealed       BLOB NOT NULL
        )""",
        """CREATE TABLE policies (
            version      INTEGER PRIMARY KEY CHECK (version >= 1),
            created_at   REAL NOT NULL,
            created_by   TEXT NOT NULL DEFAULT '',
            signed       BLOB NOT NULL
        )""",
        """CREATE TABLE vector_pool (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            rid          TEXT NOT NULL UNIQUE,
            sid          TEXT NOT NULL,
            station_id   TEXT NOT NULL,
            mode         TEXT NOT NULL,
            kind         TEXT NOT NULL CHECK (kind IN ('anchor', 'adaptive')),
            used         INTEGER NOT NULL DEFAULT 0,
            created_at   REAL NOT NULL,
            sealed       BLOB NOT NULL
        )""",
        "CREATE INDEX vector_pool_owner ON vector_pool (sid, station_id, mode, kind)",
        """CREATE TABLE reenroll_requests (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            sid          TEXT NOT NULL,
            station_id   TEXT NOT NULL,
            mode         TEXT NOT NULL CHECK (mode IN ('login', 'continuous')),
            status       TEXT NOT NULL CHECK (status IN
                         ('pending', 'approved', 'declined', 'used', 'expired')),
            created_at   REAL NOT NULL,
            decided_at   REAL,
            decided_by   TEXT,
            expires_at   REAL
        )""",
        """CREATE TABLE audit_log (
            seq          INTEGER PRIMARY KEY,
            at           REAL NOT NULL,
            received_at  REAL NOT NULL,
            source       TEXT NOT NULL CHECK (source IN ('station', 'admin', 'server')),
            station_id   TEXT,
            sid          TEXT,
            actor        TEXT,
            kind         TEXT NOT NULL,
            station_seq  INTEGER,
            details      BLOB NOT NULL,
            mac          BLOB NOT NULL
        )""",
        "CREATE UNIQUE INDEX audit_station_seq ON audit_log (station_id, station_seq)",
        "CREATE INDEX audit_kind ON audit_log (kind)",
        """CREATE TABLE admins (
            username     TEXT PRIMARY KEY,
            pw_hash      TEXT NOT NULL,
            role         TEXT NOT NULL CHECK (role IN ('admin', 'auditor')),
            enabled      INTEGER NOT NULL DEFAULT 1,
            created_at   REAL NOT NULL
        )""",
        """CREATE TABLE admin_sessions (
            token_hash   TEXT PRIMARY KEY,
            username     TEXT NOT NULL REFERENCES admins(username) ON DELETE CASCADE,
            csrf_token   TEXT NOT NULL,
            created_at   REAL NOT NULL,
            last_seen    REAL NOT NULL
        )""",
        """CREATE TABLE login_throttle (
            key          TEXT PRIMARY KEY,
            failures     INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0,
            updated_at   REAL NOT NULL
        )""",
        "PRAGMA user_version = 1",
    ],
    # --- версия 2 (инкремент 5): срок хранения журнала, TOTP администраторов ---
    [
        """CREATE TABLE audit_checkpoint (
            id           INTEGER PRIMARY KEY CHECK (id = 1),
            seq          INTEGER NOT NULL,
            mac          BLOB NOT NULL,
            purged_at    REAL NOT NULL,
            archive      TEXT NOT NULL,
            signature    BLOB NOT NULL
        )""",
        "ALTER TABLE admins ADD COLUMN totp_secret BLOB",
        "ALTER TABLE admins ADD COLUMN totp_pending BLOB",
        "ALTER TABLE admins ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE admins ADD COLUMN totp_enrolled_at REAL",
        "ALTER TABLE admin_sessions ADD COLUMN stage TEXT NOT NULL DEFAULT 'full'",
        "PRAGMA user_version = 2",
    ],
]

SCHEMA_VERSION = len(MIGRATIONS)
if not all(m[-1] == f"PRAGMA user_version = {i + 1}" for i, m in enumerate(MIGRATIONS)):
    raise RuntimeError("каждая миграция должна завершаться PRAGMA user_version")


class Database:
    def __init__(self, path: str) -> None:
        self._path = path
        self._lock = threading.RLock()
        if path != ":memory:" and not os.path.exists(path):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
        self._conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        if path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._migrate()

    def _migrate(self) -> None:
        with self._lock:
            current = self._conn.execute("PRAGMA user_version").fetchone()[0]
            if current > SCHEMA_VERSION:
                raise RuntimeError("схема БД новее, чем поддерживает сервер")
            for version in range(current, SCHEMA_VERSION):
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    for stmt in MIGRATIONS[version]:
                        self._conn.execute(stmt)
                    self._conn.execute("COMMIT")
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise

    @contextmanager
    def tx(self) -> Iterator["Database"]:
        """Транзакция BEGIN IMMEDIATE; при исключении — откат. Вложенный вызов
        в том же потоке выполняется в рамках внешней транзакции."""
        with self._lock:
            if self._conn.in_transaction:
                yield self
                return
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, tuple(params))

    def one(self, sql: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchone()

    def all(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
