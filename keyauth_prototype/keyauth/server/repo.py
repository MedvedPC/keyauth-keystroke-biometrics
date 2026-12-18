"""Репозитории сервера: доступ к таблицам БД.

Только параметризованные запросы с постоянным текстом SQL; значения из
запросов станций и форм панели передаются исключительно как параметры.
Бизнес-правила (права, версии, адаптация) — в keyauth.server.issuing и
keyauth.server.adaptation; здесь — только чтение и запись строк.
"""
from __future__ import annotations

import time
from sqlite3 import Row
from typing import Iterable, Optional

from .db import Database


class StationRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, station_id: str, cert_sha256: str, description: str = "") -> None:
        self._db.execute(
            "INSERT INTO stations (station_id, cert_sha256, description, created_at)"
            " VALUES (?, ?, ?, ?)", (station_id, cert_sha256, description, time.time()))

    def get(self, station_id: str) -> Optional[Row]:
        return self._db.one("SELECT * FROM stations WHERE station_id = ?", (station_id,))

    def list(self) -> list[Row]:
        return self._db.all("SELECT * FROM stations ORDER BY station_id")

    def set_enabled(self, station_id: str, enabled: bool) -> None:
        self._db.execute("UPDATE stations SET enabled = ? WHERE station_id = ?",
                         (int(enabled), station_id))

    def set_certificate(self, station_id: str, cert_sha256: str) -> None:
        self._db.execute("UPDATE stations SET cert_sha256 = ? WHERE station_id = ?",
                         (cert_sha256, station_id))

    def set_last_audit_seq(self, station_id: str, seq: int) -> None:
        self._db.execute("UPDATE stations SET last_audit_seq = ? WHERE station_id = ?",
                         (seq, station_id))


class UserRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, sid: str, display_name: str) -> None:
        self._db.execute("INSERT INTO users (sid, display_name, created_at) VALUES (?, ?, ?)",
                         (sid, display_name, time.time()))

    def get(self, sid: str) -> Optional[Row]:
        return self._db.one("SELECT * FROM users WHERE sid = ?", (sid,))

    def list(self) -> list[Row]:
        return self._db.all("SELECT * FROM users ORDER BY display_name, sid")

    def set_enabled(self, sid: str, enabled: bool) -> None:
        self._db.execute("UPDATE users SET enabled = ? WHERE sid = ?", (int(enabled), sid))

    def set_adaptation(self, sid: str, enabled: bool) -> None:
        self._db.execute("UPDATE users SET adaptation_enabled = ? WHERE sid = ?",
                         (int(enabled), sid))

    def delete(self, sid: str) -> None:
        """Удаляет пользователя вместе с шаблонами, пулами векторов и запросами."""
        with self._db.tx():
            for sql in ("DELETE FROM templates WHERE sid = ?",
                        "DELETE FROM vector_pool WHERE sid = ?",
                        "DELETE FROM adaptation_candidates WHERE sid = ?",
                        "DELETE FROM reenroll_requests WHERE sid = ?",
                        "DELETE FROM users WHERE sid = ?"):
                self._db.execute(sql, (sid,))

    # --- привязка к станциям ---
    def bind(self, sid: str, station_id: str, enroll_allowed: bool = True) -> None:
        self._db.execute(
            "INSERT INTO user_stations (sid, station_id, enroll_allowed, created_at)"
            " VALUES (?, ?, ?, ?) ON CONFLICT (sid, station_id)"
            " DO UPDATE SET enroll_allowed = excluded.enroll_allowed",
            (sid, station_id, int(enroll_allowed), time.time()))

    def unbind(self, sid: str, station_id: str) -> None:
        self._db.execute("DELETE FROM user_stations WHERE sid = ? AND station_id = ?",
                         (sid, station_id))

    def binding(self, sid: str, station_id: str) -> Optional[Row]:
        return self._db.one("SELECT * FROM user_stations WHERE sid = ? AND station_id = ?",
                            (sid, station_id))

    def bindings(self, sid: str) -> list[Row]:
        return self._db.all("SELECT * FROM user_stations WHERE sid = ? ORDER BY station_id",
                            (sid,))

    def set_enroll_allowed(self, sid: str, station_id: str, allowed: bool) -> None:
        self._db.execute(
            "UPDATE user_stations SET enroll_allowed = ? WHERE sid = ? AND station_id = ?",
            (int(allowed), sid, station_id))


class TemplateRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def max_version(self, sid: str, station_id: str, mode: str) -> int:
        row = self._db.one(
            "SELECT MAX(version) AS v FROM templates WHERE sid = ? AND station_id = ? AND mode = ?",
            (sid, station_id, mode))
        return int(row["v"] or 0)

    def latest(self, sid: str, station_id: str, mode: str) -> Optional[Row]:
        return self._db.one(
            "SELECT * FROM templates WHERE sid = ? AND station_id = ? AND mode = ?"
            " ORDER BY version DESC LIMIT 1", (sid, station_id, mode))

    def get(self, sid: str, station_id: str, mode: str, version: int) -> Optional[Row]:
        return self._db.one(
            "SELECT * FROM templates WHERE sid = ? AND station_id = ? AND mode = ?"
            " AND version = ?", (sid, station_id, mode, version))

    def insert(self, sid: str, station_id: str, mode: str, version: int, source: str,
               parent_version: Optional[int], created_by: str, sealed: bytes) -> None:
        self._db.execute(
            "INSERT INTO templates (sid, station_id, mode, version, source, parent_version,"
            " created_at, created_by, sealed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (sid, station_id, mode, version, source, parent_version, time.time(),
             created_by, sealed))

    def versions(self, sid: str, station_id: str, mode: str) -> list[Row]:
        return self._db.all(
            "SELECT sid, station_id, mode, version, source, parent_version, created_at,"
            " created_by FROM templates WHERE sid = ? AND station_id = ? AND mode = ?"
            " ORDER BY version DESC", (sid, station_id, mode))

    def summary(self) -> list[Row]:
        """Последняя версия каждого шаблона (для панели)."""
        return self._db.all(
            "SELECT sid, station_id, mode, MAX(version) AS version, COUNT(*) AS total"
            " FROM templates GROUP BY sid, station_id, mode ORDER BY sid, station_id, mode")


class CandidateRepo:
    """Кандидаты адаптации, ожидающие подтверждения администратора."""

    def __init__(self, db: Database) -> None:
        self._db = db

    def insert(self, sid: str, station_id: str, mode: str, parent_version: int,
               drift: float, rid: str, sealed: bytes) -> int:
        cur = self._db.execute(
            "INSERT INTO adaptation_candidates (sid, station_id, mode, parent_version, drift,"
            " status, created_at, rid, sealed) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
            (sid, station_id, mode, parent_version, drift, time.time(), rid, sealed))
        return int(cur.lastrowid)

    def get(self, cand_id: int) -> Optional[Row]:
        return self._db.one("SELECT * FROM adaptation_candidates WHERE id = ?", (cand_id,))

    def pending(self) -> list[Row]:
        return self._db.all(
            "SELECT id, sid, station_id, mode, parent_version, drift, created_at"
            " FROM adaptation_candidates WHERE status = 'pending' ORDER BY id")

    def has_pending(self, sid: str, station_id: str, mode: str) -> bool:
        return self._db.one(
            "SELECT 1 FROM adaptation_candidates WHERE sid = ? AND station_id = ?"
            " AND mode = ? AND status = 'pending'", (sid, station_id, mode)) is not None

    def decide(self, cand_id: int, status: str, admin: str) -> None:
        self._db.execute(
            "UPDATE adaptation_candidates SET status = ?, decided_at = ?, decided_by = ?"
            " WHERE id = ? AND status = 'pending'", (status, time.time(), admin, cand_id))

    def decline_pending(self, sid: str, station_id: str, mode: str, actor: str) -> None:
        self._db.execute(
            "UPDATE adaptation_candidates SET status = 'declined', decided_at = ?,"
            " decided_by = ? WHERE sid = ? AND station_id = ? AND mode = ?"
            " AND status = 'pending'", (time.time(), actor, sid, station_id, mode))


class PolicyRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def latest(self) -> Optional[Row]:
        return self._db.one("SELECT * FROM policies ORDER BY version DESC LIMIT 1")

    def insert(self, version: int, created_by: str, signed: bytes) -> None:
        self._db.execute(
            "INSERT INTO policies (version, created_at, created_by, signed) VALUES (?, ?, ?, ?)",
            (version, time.time(), created_by, signed))

    def history(self) -> list[Row]:
        return self._db.all(
            "SELECT version, created_at, created_by FROM policies ORDER BY version DESC")


class PoolRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, sid: str, station_id: str, mode: str, kind: str, rid: str,
            sealed: bytes) -> None:
        self._db.execute(
            "INSERT INTO vector_pool (rid, sid, station_id, mode, kind, created_at, sealed)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (rid, sid, station_id, mode, kind, time.time(), sealed))

    def rows(self, sid: str, station_id: str, mode: str, kind: str) -> list[Row]:
        return self._db.all(
            "SELECT * FROM vector_pool WHERE sid = ? AND station_id = ? AND mode = ?"
            " AND kind = ? ORDER BY id", (sid, station_id, mode, kind))

    def count_unused(self, sid: str, station_id: str, mode: str) -> int:
        row = self._db.one(
            "SELECT COUNT(*) AS n FROM vector_pool WHERE sid = ? AND station_id = ?"
            " AND mode = ? AND kind = 'adaptive' AND used = 0", (sid, station_id, mode))
        return int(row["n"])

    def clear_owner(self, sid: str, station_id: str, mode: str) -> None:
        self._db.execute(
            "DELETE FROM vector_pool WHERE sid = ? AND station_id = ? AND mode = ?",
            (sid, station_id, mode))

    def delete_ids(self, ids: Iterable[int]) -> None:
        for row_id in ids:
            self._db.execute("DELETE FROM vector_pool WHERE id = ?", (int(row_id),))

    def mark_used(self, ids: Iterable[int]) -> None:
        for row_id in ids:
            self._db.execute("UPDATE vector_pool SET used = 1 WHERE id = ?", (int(row_id),))


class ReenrollRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def create(self, sid: str, station_id: str, mode: str) -> int:
        cur = self._db.execute(
            "INSERT INTO reenroll_requests (sid, station_id, mode, status, created_at)"
            " VALUES (?, ?, ?, 'pending', ?)", (sid, station_id, mode, time.time()))
        return int(cur.lastrowid)

    def get(self, req_id: int) -> Optional[Row]:
        return self._db.one("SELECT * FROM reenroll_requests WHERE id = ?", (req_id,))

    def find_open(self, sid: str, station_id: str, mode: str) -> Optional[Row]:
        return self._db.one(
            "SELECT * FROM reenroll_requests WHERE sid = ? AND station_id = ? AND mode = ?"
            " AND status IN ('pending', 'approved') ORDER BY id DESC LIMIT 1",
            (sid, station_id, mode))

    def list(self, status: Optional[str] = None) -> list[Row]:
        return self._db.all(
            "SELECT * FROM reenroll_requests WHERE (? IS NULL OR status = ?)"
            " ORDER BY id DESC LIMIT 200", (status, status))

    def decide(self, req_id: int, status: str, admin: str,
               expires_at: Optional[float]) -> None:
        self._db.execute(
            "UPDATE reenroll_requests SET status = ?, decided_at = ?, decided_by = ?,"
            " expires_at = ? WHERE id = ? AND status = 'pending'",
            (status, time.time(), admin, expires_at, req_id))

    def set_status(self, req_id: int, status: str) -> None:
        self._db.execute("UPDATE reenroll_requests SET status = ? WHERE id = ?",
                         (status, req_id))


class AdminRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def add(self, username: str, pw_hash: str, role: str) -> None:
        self._db.execute(
            "INSERT INTO admins (username, pw_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (username, pw_hash, role, time.time()))

    def get(self, username: str) -> Optional[Row]:
        return self._db.one("SELECT * FROM admins WHERE username = ?", (username,))

    def list(self) -> list[Row]:
        return self._db.all(
            "SELECT username, role, enabled, created_at, totp_enrolled_at FROM admins"
            " ORDER BY username")

    def set_enabled(self, username: str, enabled: bool) -> None:
        self._db.execute("UPDATE admins SET enabled = ? WHERE username = ?",
                         (int(enabled), username))

    def set_hash(self, username: str, pw_hash: str) -> None:
        self._db.execute("UPDATE admins SET pw_hash = ? WHERE username = ?",
                         (pw_hash, username))

    def count_enabled_admins(self) -> int:
        return int(self._db.one(
            "SELECT COUNT(*) AS n FROM admins WHERE role = 'admin' AND enabled = 1")["n"])

    # --- TOTP (секреты хранятся зашифрованными, см. panel.app) ---
    def set_totp_pending(self, username: str, sealed: bytes) -> None:
        self._db.execute("UPDATE admins SET totp_pending = ? WHERE username = ?",
                         (sealed, username))

    def confirm_totp(self, username: str, sealed: bytes, step: int) -> None:
        self._db.execute(
            "UPDATE admins SET totp_secret = ?, totp_pending = NULL, totp_last_step = ?,"
            " totp_enrolled_at = ? WHERE username = ?", (sealed, step, time.time(), username))

    def advance_totp_step(self, username: str, step: int) -> bool:
        """Запоминает шаг принятого кода; False, если шаг не больше уже принятого
        (код уже использован, в том числе параллельным запросом)."""
        cur = self._db.execute(
            "UPDATE admins SET totp_last_step = ? WHERE username = ? AND totp_last_step < ?",
            (step, username, step))
        return cur.rowcount == 1

    def reset_totp(self, username: str) -> None:
        self._db.execute(
            "UPDATE admins SET totp_secret = NULL, totp_pending = NULL, totp_last_step = 0,"
            " totp_enrolled_at = NULL WHERE username = ?", (username,))


class SessionRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def create(self, token_hash: str, username: str, csrf_token: str,
               stage: str = "full") -> None:
        now = time.time()
        self._db.execute(
            "INSERT INTO admin_sessions (token_hash, username, csrf_token, created_at, last_seen,"
            " stage) VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash, username, csrf_token, now, now, stage))

    def get(self, token_hash: str) -> Optional[Row]:
        return self._db.one("SELECT * FROM admin_sessions WHERE token_hash = ?", (token_hash,))

    def touch(self, token_hash: str) -> None:
        self._db.execute("UPDATE admin_sessions SET last_seen = ? WHERE token_hash = ?",
                         (time.time(), token_hash))

    def delete(self, token_hash: str) -> None:
        self._db.execute("DELETE FROM admin_sessions WHERE token_hash = ?", (token_hash,))

    def delete_for_user(self, username: str) -> None:
        self._db.execute("DELETE FROM admin_sessions WHERE username = ?", (username,))

    def purge(self, idle_before: float, created_before: float) -> None:
        self._db.execute("DELETE FROM admin_sessions WHERE last_seen < ? OR created_at < ?",
                         (idle_before, created_before))


class ThrottleRepo:
    def __init__(self, db: Database) -> None:
        self._db = db

    def get(self, key: str) -> Optional[Row]:
        return self._db.one("SELECT * FROM login_throttle WHERE key = ?", (key,))

    def save(self, key: str, failures: int, locked_until: float) -> None:
        self._db.execute(
            "INSERT INTO login_throttle (key, failures, locked_until, updated_at)"
            " VALUES (?, ?, ?, ?) ON CONFLICT (key) DO UPDATE SET"
            " failures = excluded.failures, locked_until = excluded.locked_until,"
            " updated_at = excluded.updated_at", (key, failures, locked_until, time.time()))

    def reset(self, key: str) -> None:
        self._db.execute("DELETE FROM login_throttle WHERE key = ?", (key,))


class Repositories:
    """Набор репозиториев над одной БД."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.stations = StationRepo(db)
        self.users = UserRepo(db)
        self.templates = TemplateRepo(db)
        self.candidates = CandidateRepo(db)
        self.policies = PolicyRepo(db)
        self.pool = PoolRepo(db)
        self.reenroll = ReenrollRepo(db)
        self.admins = AdminRepo(db)
        self.sessions = SessionRepo(db)
        self.throttle = ThrottleRepo(db)
