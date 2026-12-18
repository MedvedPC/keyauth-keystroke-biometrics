"""Журнал сервера: события станций, действия администраторов, события сервера.

Хранение (решение от 10.10.2026):
- поля для фильтрации в панели (время, источник, вид события, станция,
  пользователь, администратор) хранятся открыто — они нужны для поиска и не
  содержат биометрических данных;
- детали события (поля: оценки, причины, версии) зашифрованы AES-256-GCM;
  associated data — открытый заголовок записи вместе с её номером;
- поверх записей — цепочка HMAC-SHA256:
      mac_i = HMAC(k_mac, mac_{i−1} ‖ заголовок_i ‖ шифртекст деталей_i),
  mac_0 — HMAC от постоянной метки. Номера записей идут подряд, поэтому
  изменение, удаление из середины или перестановка записей обнаруживаются
  проверкой verify_chain.

Срок хранения (инкремент 5, keyauth.server.retention): записи старше срока
выгружаются в подписанный архив и удаляются из начала журнала; в БД остаётся
контрольная точка — номер и mac последней удалённой записи, подписанные
Ed25519 сервера. verify_chain начинает проверку с неё (подпись проверяется),
поэтому удаление по сроку не ломает цепочку, а удаление в обход процедуры —
обнаруживается. Усечение хвоста обнаруживается сравнением с внешними
контрольными точками конца журнала (anchor), которые пишутся в каталог
архива.

Поля событий проверяются: запрещённые ключи (коды клавиш, текст, пароль)
отвергаются, значения — только скаляры ограниченной длины. Ключи
шифрования и HMAC — разные подключи связки ключей сервера.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import time
from dataclasses import dataclass
from typing import Any, Optional

from ..crypto.ed25519 import Ed25519Verifier
from ..crypto.errors import CryptoError
from ..service.audit import check_audit_fields
from .db import Database
from .sealing import Sealer

SOURCES = frozenset({"station", "admin", "server"})
_GENESIS = b"keyauth/server/log/genesis/v1"
_HEADER_KEYS = ("seq", "at", "received_at", "source", "station_id", "sid", "actor",
                "kind", "station_seq")
CHECKPOINT_CONTEXT = b"keyauth/server/log-checkpoint/v1\x00"


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sanitize_fields(fields: dict, max_fields: int, max_len: int) -> dict:
    """Проверяет поля события: число, ключи, типы и длину значений."""
    if not isinstance(fields, dict):
        raise ValueError("поля события: ожидается объект")
    if len(fields) > max_fields:
        raise ValueError("поля события: слишком много полей")
    check_audit_fields(fields)
    out = {}
    for key, value in fields.items():
        if not isinstance(key, str) or not 0 < len(key) <= 64:
            raise ValueError("поля события: недопустимое имя поля")
        if isinstance(value, str):
            if len(value) > max_len:
                raise ValueError("поля события: слишком длинное значение")
        elif isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError("поля события: недопустимое число")
        elif value is not None and not isinstance(value, (int, bool)):
            raise ValueError("поля события: допускаются только скалярные значения")
        out[key] = value
    return out


def record_header(row: dict) -> bytes:
    """Открытый заголовок записи журнала (входит в AD и в mac)."""
    return canonical({k: row[k] for k in _HEADER_KEYS})


def chain_mac(mac_key: bytes, prev: bytes, header: bytes, details: bytes) -> bytes:
    """mac_i = HMAC-SHA256(k, mac_{i−1} ‖ заголовок_i ‖ детали_i)."""
    return hmac.new(mac_key, prev + header + details, hashlib.sha256).digest()


def checkpoint_message(seq: int, mac: bytes, purged_at: float, archive: str) -> bytes:
    """Подписываемое содержимое контрольной точки журнала."""
    return CHECKPOINT_CONTEXT + canonical({"seq": seq, "mac": mac.hex(),
                                           "purged_at": purged_at, "archive": archive})


@dataclass(frozen=True)
class ChainStatus:
    ok: bool
    checked: int
    first_bad_seq: Optional[int] = None
    start_seq: int = 1                  # первая запись в БД после контрольной точки
    reason: str = ""                    # checkpoint_signature | gap | mac


class ServerAuditLog:
    def __init__(self, db: Database, enc_key: bytes, mac_key: bytes,
                 max_fields: int = 16, max_len: int = 256,
                 public_key: Optional[bytes] = None) -> None:
        self._db = db
        self._sealer = Sealer(enc_key)
        self._mac_key = mac_key
        self._public_key = public_key
        self._max_fields = max_fields
        self._max_len = max_len

    def _genesis(self) -> bytes:
        return hmac.new(self._mac_key, _GENESIS, hashlib.sha256).digest()

    def _mac(self, prev: bytes, header: bytes, details: bytes) -> bytes:
        return chain_mac(self._mac_key, prev, header, details)

    @staticmethod
    def _header(row: dict) -> bytes:
        return record_header(row)

    def checkpoint(self) -> Optional[dict]:
        """Контрольная точка (последняя удалённая по сроку запись) или None."""
        row = self._db.one("SELECT * FROM audit_checkpoint WHERE id = 1")
        return None if row is None else dict(row)

    def chain_start(self) -> tuple[int, bytes, Optional[dict]]:
        """(номер первой ожидаемой записи, предыдущий mac, контрольная точка)."""
        cp = self.checkpoint()
        if cp is None:
            return 1, self._genesis(), None
        return int(cp["seq"]) + 1, bytes(cp["mac"]), cp

    def _checkpoint_valid(self, cp: dict) -> bool:
        if self._public_key is None:
            return False
        message = checkpoint_message(int(cp["seq"]), bytes(cp["mac"]),
                                     float(cp["purged_at"]), cp["archive"])
        return Ed25519Verifier().verify(self._public_key, message, bytes(cp["signature"]))

    def append(self, *, source: str, kind: str, details: Optional[dict] = None,
               at: Optional[float] = None, station_id: Optional[str] = None,
               sid: Optional[str] = None, actor: Optional[str] = None,
               station_seq: Optional[int] = None) -> int:
        """Добавляет запись в журнал; возвращает её номер."""
        if source not in SOURCES:
            raise ValueError("source: неизвестный источник")
        if not isinstance(kind, str) or not 0 < len(kind) <= 64:
            raise ValueError("kind: ожидается строка до 64 символов")
        fields = sanitize_fields(details or {}, self._max_fields, self._max_len)
        now = time.time()
        with self._db.tx():
            last = self._db.one("SELECT seq, mac FROM audit_log ORDER BY seq DESC LIMIT 1")
            if last is None:                 # пустой журнал: начало или после полной очистки
                seq, prev, _ = self.chain_start()
            else:
                seq, prev = last["seq"] + 1, bytes(last["mac"])
            row = {"seq": seq, "at": float(now if at is None else at), "received_at": now,
                   "source": source, "station_id": station_id, "sid": sid, "actor": actor,
                   "kind": kind, "station_seq": station_seq}
            header = self._header(row)
            details_ct = self._sealer.seal(canonical(fields), "audit", header.decode("utf-8"))
            mac = self._mac(prev, header, details_ct)
            self._db.execute(
                "INSERT INTO audit_log (seq, at, received_at, source, station_id, sid, actor,"
                " kind, station_seq, details, mac) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (seq, row["at"], now, source, station_id, sid, actor, kind, station_seq,
                 details_ct, mac))
        return seq

    def verify_chain(self) -> ChainStatus:
        """Проверка цепочки HMAC и непрерывности номеров записей — от начала
        журнала или от подписанной контрольной точки удаления по сроку."""
        expected, prev, cp = self.chain_start()
        start = expected
        if cp is not None and not self._checkpoint_valid(cp):
            return ChainStatus(False, 0, int(cp["seq"]), start, "checkpoint_signature")
        checked = 0
        for row in self._db.all("SELECT * FROM audit_log ORDER BY seq"):
            data = dict(row)
            if data["seq"] != expected:
                return ChainStatus(False, checked, expected, start, "gap")
            mac = self._mac(prev, self._header(data), bytes(data["details"]))
            if not hmac.compare_digest(mac, bytes(data["mac"])):
                return ChainStatus(False, checked, data["seq"], start, "mac")
            prev = mac
            expected += 1
            checked += 1
        return ChainStatus(True, checked, None, start)

    def head(self) -> Optional[tuple[int, bytes]]:
        """(номер, mac) последней записи журнала или None для пустого журнала."""
        row = self._db.one("SELECT seq, mac FROM audit_log ORDER BY seq DESC LIMIT 1")
        return None if row is None else (int(row["seq"]), bytes(row["mac"]))

    def mac_of(self, seq: int) -> Optional[bytes]:
        row = self._db.one("SELECT mac FROM audit_log WHERE seq = ?", (int(seq),))
        return None if row is None else bytes(row["mac"])

    # Фильтры — одним постоянным запросом: незаданный фильтр передаётся как NULL
    # и условие «? IS NULL OR столбец = ?» для него истинно. Конкатенации SQL нет.
    _QUERY_SQL = (
        "SELECT * FROM audit_log"
        " WHERE (? IS NULL OR source = ?) AND (? IS NULL OR kind = ?)"
        " AND (? IS NULL OR station_id = ?) AND (? IS NULL OR sid = ?)"
        " AND (? IS NULL OR actor = ?) AND (? IS NULL OR at >= ?)"
        " ORDER BY seq DESC LIMIT ? OFFSET ?")
    _COUNT_SQL = (
        "SELECT COUNT(*) AS n FROM audit_log"
        " WHERE (? IS NULL OR source = ?) AND (? IS NULL OR kind = ?)"
        " AND (? IS NULL OR station_id = ?) AND (? IS NULL OR sid = ?)"
        " AND (? IS NULL OR actor = ?) AND (? IS NULL OR at >= ?)")

    @staticmethod
    def _filter_params(filters: dict) -> list:
        params: list = []
        for column in ("source", "kind", "station_id", "sid", "actor"):
            value = filters.get(column) or None
            params += [value, value]
        since = filters.get("since")
        since = None if since is None else float(since)
        return params + [since, since]

    def query(self, filters: Optional[dict] = None, limit: int = 50,
              offset: int = 0) -> list[dict]:
        """Записи журнала (новые первыми) с расшифрованными деталями."""
        rows = self._db.all(self._QUERY_SQL,
                            self._filter_params(filters or {}) + [int(limit), int(offset)])
        out = []
        for row in rows:
            data = dict(row)
            try:
                plain = self._sealer.open(bytes(data["details"]), "audit",
                                          self._header(data).decode("utf-8"))
                details = json.loads(plain)
            except (CryptoError, ValueError):
                details = {"_integrity": "нарушена"}
            data.pop("mac")
            data["details"] = details
            out.append(data)
        return out

    def count(self, filters: Optional[dict] = None) -> int:
        return int(self._db.one(self._COUNT_SQL, self._filter_params(filters or {}))["n"])

    def distinct_kinds(self) -> list[str]:
        return [r["kind"] for r in self._db.all(
            "SELECT DISTINCT kind FROM audit_log ORDER BY kind")]
