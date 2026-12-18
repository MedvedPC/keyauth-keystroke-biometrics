"""Срок хранения журнала сервера: архив, контрольная точка, якоря конца журнала.

Решение от 10.10.2026: записи журнала хранятся в БД audit_retention_days
(по умолчанию 365) дней по времени приёма сервером (received_at — время
сервера, а не станции). Очистка (purge):
1. проверяется целостность цепочки; при нарушении очистка не выполняется
   (уничтожать доказательства нельзя) — событие audit_purge_refused;
2. удаляется только начало журнала: все записи до первой записи моложе
   срока, поэтому номера оставшихся записей идут подряд;
3. удаляемые записи выгружаются в архивный файл JSON Lines в том виде, в
   каком хранятся в БД (детали зашифрованы, mac сохранены); последняя строка
   архива — подпись Ed25519 над SHA-256 всех предыдущих строк;
4. в той же транзакции записи удаляются и сохраняется контрольная точка —
   номер и mac последней удалённой записи, подписанные Ed25519;
5. в журнал добавляется событие audit_purged, затем фиксируется якорь конца
   журнала.

Якорь (anchor) — подписанные номер и mac последней записи журнала, файл
в каталоге архива, то есть вне БД. Если журнал в БД заканчивается раньше
номера последнего якоря или mac записи не совпадает с якорем, обнаружено
усечение или подмена хвоста (известное ограничение инкремента 4).

Архив проверяется командой verify-archive: подпись, порядок номеров и, при
наличии ключа HMAC журнала, цепочка mac от предыдущей записи.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Optional

from ..crypto.ed25519 import Ed25519Verifier
from .auditlog import ServerAuditLog, canonical, chain_mac, checkpoint_message, record_header
from .db import Database
from .keys import KeyProvider

log = logging.getLogger("keyauth.server.retention")

ARCHIVE_FORMAT = 1
ARCHIVE_CONTEXT = b"keyauth/server/log-archive/v1\x00"
ANCHOR_CONTEXT = b"keyauth/server/log-anchor/v1\x00"
_ANCHOR_RE = re.compile(r"^anchor_(\d{10})_(\d{10})\.json$")
_RECORD_KEYS = ("seq", "at", "received_at", "source", "station_id", "sid", "actor", "kind",
                "station_seq")
SECONDS_PER_DAY = 86400


@dataclass(frozen=True)
class PurgeResult:
    purged: int
    first_seq: Optional[int] = None
    last_seq: Optional[int] = None
    archive: Optional[str] = None
    refused: bool = False


@dataclass(frozen=True)
class TailStatus:
    ok: bool
    anchor_seq: Optional[int]
    reason: str = ""          # no_anchor | anchor_signature | truncated | mismatch


@dataclass(frozen=True)
class ArchiveStatus:
    ok: bool
    records: int
    first_seq: Optional[int] = None
    last_seq: Optional[int] = None
    reason: str = ""


def _write_new(path: str, data: bytes) -> None:
    """Новый файл с правами 0600 (существующий не перезаписывается), fsync."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def anchor_message(seq: int, mac: bytes, at: float) -> bytes:
    return ANCHOR_CONTEXT + canonical({"seq": seq, "mac": mac.hex(), "at": at})


class LogRetention:
    def __init__(self, db: Database, audit: ServerAuditLog, keys: KeyProvider,
                 archive_dir: str, retention_days: int) -> None:
        if retention_days < 1:
            raise ValueError("retention_days: ожидается >= 1")
        self._db = db
        self._audit = audit
        self._keys = keys
        self._dir = os.path.abspath(archive_dir)
        self._days = retention_days
        self._lock = threading.Lock()

    @property
    def archive_dir(self) -> str:
        return self._dir

    def _ensure_dir(self) -> None:
        os.makedirs(self._dir, mode=0o700, exist_ok=True)

    def _sign(self, message: bytes) -> bytes:
        return self._keys.signer().sign(self._keys.signing_key(), message)

    # ------------------------------------------------------------------
    # Очистка по сроку
    # ------------------------------------------------------------------
    def purge(self, now: Optional[float] = None, actor: Optional[str] = None) -> PurgeResult:
        """Выгружает в архив и удаляет записи старше срока хранения."""
        now = time.time() if now is None else now
        cutoff = now - self._days * SECONDS_PER_DAY
        with self._lock, self._db.tx():
            status = self._audit.verify_chain()
            if not status.ok:
                self._audit.append(source="server", kind="audit_purge_refused", actor=actor,
                                   details={"reason": status.reason,
                                            "first_bad_seq": status.first_bad_seq})
                return PurgeResult(0, refused=True)
            newer = self._db.one("SELECT MIN(seq) AS s FROM audit_log WHERE received_at >= ?",
                                 (cutoff,))["s"]
            head = self._audit.head()
            if head is None:
                return PurgeResult(0)
            last_seq = head[0] if newer is None else int(newer) - 1
            rows = [dict(r) for r in self._db.all(
                "SELECT * FROM audit_log WHERE seq <= ? ORDER BY seq", (last_seq,))]
            if not rows:
                return PurgeResult(0)
            _, prev_mac, _ = self._audit.chain_start()
            name = self._write_archive(rows, prev_mac, now)
            last_mac = bytes(rows[-1]["mac"])
            signature = self._sign(checkpoint_message(last_seq, last_mac, now, name))
            self._db.execute("DELETE FROM audit_log WHERE seq <= ?", (last_seq,))
            self._db.execute(
                "INSERT INTO audit_checkpoint (id, seq, mac, purged_at, archive, signature)"
                " VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET seq = excluded.seq,"
                " mac = excluded.mac, purged_at = excluded.purged_at,"
                " archive = excluded.archive, signature = excluded.signature",
                (last_seq, last_mac, now, name, signature))
            first_seq = int(rows[0]["seq"])
            self._audit.append(source="admin" if actor else "server", kind="audit_purged",
                               actor=actor,
                               details={"first_seq": first_seq, "last_seq": last_seq,
                                        "count": len(rows), "archive": name,
                                        "retention_days": self._days})
        self.anchor_head(now)
        return PurgeResult(len(rows), first_seq, last_seq, name)

    def _write_archive(self, rows: list[dict], prev_mac: bytes, now: float) -> str:
        self._ensure_dir()
        first, last = int(rows[0]["seq"]), int(rows[-1]["seq"])
        name = f"audit_{first:010d}_{last:010d}_{int(now):010d}.jsonl"
        lines = [canonical({"type": "header", "format": ARCHIVE_FORMAT, "first_seq": first,
                            "last_seq": last, "prev_mac": prev_mac.hex(),
                            "created_at": now})]
        for row in rows:
            rec = {k: row[k] for k in _RECORD_KEYS}
            rec.update({"type": "record",
                        "details": base64.b64encode(bytes(row["details"])).decode("ascii"),
                        "mac": bytes(row["mac"]).hex()})
            lines.append(canonical(rec))
        body = b"\n".join(lines) + b"\n"
        digest = hashlib.sha256(body).hexdigest()
        message = ARCHIVE_CONTEXT + canonical({"sha256": digest, "first_seq": first,
                                               "last_seq": last})
        footer = canonical({"type": "signature", "sha256": digest,
                            "signature": base64.b64encode(self._sign(message)).decode("ascii")})
        _write_new(os.path.join(self._dir, name), body + footer + b"\n")
        return name

    # ------------------------------------------------------------------
    # Якоря конца журнала
    # ------------------------------------------------------------------
    def anchor_head(self, now: Optional[float] = None) -> Optional[str]:
        """Фиксирует подписанные номер и mac последней записи вне БД."""
        head = self._audit.head()
        if head is None:
            return None
        now = time.time() if now is None else now
        seq, mac = head
        self._ensure_dir()
        name = f"anchor_{seq:010d}_{int(now):010d}.json"
        path = os.path.join(self._dir, name)
        if os.path.exists(path):
            return name
        signature = self._sign(anchor_message(seq, mac, now))
        _write_new(path, canonical({"seq": seq, "mac": mac.hex(), "at": now,
                                    "signature": base64.b64encode(signature).decode("ascii")}))
        return name

    def latest_anchor(self) -> Optional[dict]:
        """Якорь с наибольшим номером записи (подпись проверяется в check_tail)."""
        if not os.path.isdir(self._dir):
            return None
        best = None
        for name in os.listdir(self._dir):
            match = _ANCHOR_RE.fullmatch(name)
            if match and (best is None or (int(match[1]), int(match[2])) > best[0]):
                best = ((int(match[1]), int(match[2])), name)
        if best is None:
            return None
        with open(os.path.join(self._dir, best[1]), "rb") as fh:
            data = json.loads(fh.read(4096))
        return data if isinstance(data, dict) else None

    def check_tail(self) -> TailStatus:
        """Сверка конца журнала в БД с последним якорем."""
        anchor = self.latest_anchor()
        if anchor is None:
            return TailStatus(True, None, "no_anchor")
        try:
            seq, mac = int(anchor["seq"]), bytes.fromhex(anchor["mac"])
            signature = base64.b64decode(anchor["signature"], validate=True)
            message = anchor_message(seq, mac, float(anchor["at"]))
        except (KeyError, TypeError, ValueError, binascii.Error):
            return TailStatus(False, None, "anchor_signature")
        if not Ed25519Verifier().verify(self._keys.public_key(), message, signature):
            return TailStatus(False, seq, "anchor_signature")
        cp = self._audit.checkpoint()
        if cp is not None and seq <= int(cp["seq"]):
            ok = seq < int(cp["seq"]) or hmac.compare_digest(bytes(cp["mac"]), mac)
            return TailStatus(ok, seq, "" if ok else "mismatch")
        head = self._audit.head()
        if head is None or head[0] < seq:
            return TailStatus(False, seq, "truncated")
        stored = self._audit.mac_of(seq)
        if stored is None or not hmac.compare_digest(stored, mac):
            return TailStatus(False, seq, "mismatch")
        return TailStatus(True, seq)


def verify_archive(path: str, public_key: bytes,
                   mac_key: Optional[bytes] = None) -> ArchiveStatus:
    """Проверка архива журнала: подпись, номера записей, при наличии ключа —
    цепочка mac. Детали записей не расшифровываются."""
    with open(path, "rb") as fh:
        content = fh.read()
    lines = content.rstrip(b"\n").split(b"\n")
    if len(lines) < 3:
        return ArchiveStatus(False, 0, reason="format")
    body = b"\n".join(lines[:-1]) + b"\n"
    try:
        header = json.loads(lines[0])
        footer = json.loads(lines[-1])
        records = [json.loads(line) for line in lines[1:-1]]
        signature = base64.b64decode(footer["signature"], validate=True)
        first, last = int(header["first_seq"]), int(header["last_seq"])
        prev = bytes.fromhex(header["prev_mac"])
    except (ValueError, KeyError, TypeError, binascii.Error):
        return ArchiveStatus(False, 0, reason="format")
    digest = hashlib.sha256(body).hexdigest()
    message = ARCHIVE_CONTEXT + canonical({"sha256": digest, "first_seq": first,
                                           "last_seq": last})
    if footer.get("sha256") != digest or not Ed25519Verifier().verify(
            public_key, message, signature):
        return ArchiveStatus(False, len(records), first, last, "signature")
    expected = first
    for rec in records:
        if rec.get("type") != "record" or rec.get("seq") != expected:
            return ArchiveStatus(False, len(records), first, last, "gap")
        if mac_key is not None:
            details = base64.b64decode(rec["details"], validate=True)
            mac = chain_mac(mac_key, prev, record_header(rec), details)
            if not hmac.compare_digest(mac.hex(), rec["mac"]):
                return ArchiveStatus(False, len(records), first, last, "mac")
            prev = mac
        expected += 1
    if expected - 1 != last:
        return ArchiveStatus(False, len(records), first, last, "gap")
    return ArchiveStatus(True, len(records), first, last)


class RetentionScheduler(threading.Thread):
    """Периодическая очистка журнала в процессе панели (раз в interval_s)."""

    def __init__(self, retention: LogRetention, interval_s: int) -> None:
        super().__init__(name="keyauth-log-retention", daemon=True)
        self._retention = retention
        self._interval = interval_s
        self._stopped = threading.Event()

    def run(self) -> None:
        while not self._stopped.is_set():
            try:
                self._retention.purge()
            except Exception as exc:  # noqa: BLE001 — поток не должен завершаться
                log.error("очистка журнала не выполнена: %s", type(exc).__name__)
            self._stopped.wait(self._interval)

    def stop(self) -> None:
        self._stopped.set()
