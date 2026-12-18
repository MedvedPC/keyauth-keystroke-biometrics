"""Пакеты результатов для экспериментатора (.kcpkg).

Участник передаёт пакеты любым удобным способом (почта, мессенджер,
флешка): содержимое зашифровано на открытый ключ X25519 экспериментатора
(crypto.seal), прочитать его может только экспериментатор.

Формат файла:
    MAGIC | длина заголовка (uint32 BE) | заголовок JSON | запечатанное тело
Заголовок открыт (вид пакета, код участника, идентификатор пакета, ключ
получателя) и аутентифицирован: SHA-256 заголовка входит в associated data.
Тело — JSON, сжатый zlib: для сессии — записи заданий с отметками и
SHA-256 содержимого каждого задания; для запроса на удаление — список
заданий. В тело входит токен участника: по нему экспериментатор сверяет,
что пакеты и запросы на удаление пришли с одного и того же профиля.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import zlib
from pathlib import Path

from . import __version__
from .codes import is_participant_id
from .crypto import IntegrityError, key_id, seal, unseal
from .events import encode_item
from .localstore import LocalStore, atomic_write
from .records import RecordContent, validate_header

MAGIC = b"KCPKG01\n"
PACKAGE_VERSION = 1
_AD_DOMAIN = b"keycollect/package/v1\x00"
MAX_HEADER_BYTES = 4096
KINDS = ("session", "deletion")


def task_digest(chunks: list) -> str:
    """SHA-256 канонического JSON блоков задания (контроль целостности при импорте)."""
    raw = json.dumps(chunks, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def content_to_json(content: RecordContent) -> dict:
    """Запись задания в виде, пригодном для пакета."""
    chunks = [{"seg": c.seg, "freq": c.freq, "items": [encode_item(i) for i in c.items]}
              for c in content.chunks]
    return {"header": content.header, "complete": content.complete, "chunks": chunks,
            "sha256": task_digest(chunks)}


def _write_package(store: LocalStore, kind: str, body: dict, recipient_pub: bytes,
                   created: str, max_bytes: int) -> Path:
    pkg_id = os.urandom(8).hex()
    header = {"format": "keycollect-package", "version": PACKAGE_VERSION, "kind": kind,
              "participant": store.participant, "package_id": pkg_id, "created": created,
              "recipient": key_id(recipient_pub), "app_version": __version__}
    hraw = json.dumps(header, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")
    plain = zlib.compress(json.dumps(body, ensure_ascii=False).encode("utf-8"), 9)
    sealed = seal(recipient_pub, plain, _AD_DOMAIN + hashlib.sha256(hraw).digest())
    data = MAGIC + struct.pack(">I", len(hraw)) + hraw + sealed
    if len(data) > max_bytes:
        raise ValueError("пакет превышает допустимый размер")
    stamp = created[:19].replace(":", "").replace("-", "")
    path = store.outbox / f"{store.participant}_{kind}_{stamp}_{pkg_id[:6]}.kcpkg"
    atomic_write(path, data)
    return path


def build_session_package(store: LocalStore, session: int, recipient_pub: bytes,
                          created: str, max_bytes: int) -> Path:
    """Готовит пакет с заданиями сессии (кроме удалённых участником)."""
    p = store.profile
    if p is None:
        raise RuntimeError("профиль не загружен")
    tasks = []
    for task, state in sorted(store.session_state(session)["tasks"].items()):
        if state == "deleted":
            continue
        entry = content_to_json(store.read_task(session, task))
        entry["task"] = task
        tasks.append(entry)
    body = {
        "participant": p["participant"], "token": p["token"], "session": session,
        "consent": p["consent"], "keyboard": p["keyboard"],
        "texts_sha256": p["texts_sha256"], "profile_created": p["created"],
        "tasks": tasks,
    }
    path = _write_package(store, "session", body, recipient_pub, created, max_bytes)
    store.session_state(session)["packages"].append(path.name)
    store.save()
    return path


def build_deletion_request(store: LocalStore, items: list[dict], recipient_pub: bytes,
                           created: str, max_bytes: int) -> Path:
    """Готовит запрос на удаление уже отправленных заданий (или всех данных)."""
    p = store.profile
    if p is None:
        raise RuntimeError("профиль не загружен")
    body = {"participant": p["participant"], "token": p["token"], "items": items}
    return _write_package(store, "deletion", body, recipient_pub, created, max_bytes)


# --- сторона экспериментатора -----------------------------------------
def _decompress(data: bytes, limit: int) -> bytes:
    d = zlib.decompressobj()
    try:
        out = d.decompress(data, limit)
    except zlib.error as exc:
        raise IntegrityError("пакет: тело не распаковано") from exc
    if d.unconsumed_tail or not d.eof:
        raise IntegrityError("пакет: превышен размер распакованного тела")
    return out


def _validate_session_body(b: dict, participant: str) -> dict:
    need = {"participant", "token", "session", "consent", "keyboard", "texts_sha256",
            "profile_created", "tasks"}
    if set(b) != need or b["participant"] != participant:
        raise IntegrityError("пакет: неверный состав тела")
    if b["session"] not in (1, 2, 3, 4) or isinstance(b["session"], bool):
        raise IntegrityError("пакет: неверная сессия")
    if not isinstance(b["tasks"], list) or len(b["tasks"]) > 2:
        raise IntegrityError("пакет: неверный список заданий")
    for t in b["tasks"]:
        if not isinstance(t, dict) or set(t) != {"task", "header", "complete", "chunks", "sha256"}:
            raise IntegrityError("пакет: неверное задание")
        try:
            validate_header(t["header"])
        except ValueError as exc:
            raise IntegrityError("пакет: неверный заголовок задания") from exc
        h = t["header"]
        if h["participant"] != participant or h["session"] != b["session"] or h["task"] != t["task"]:
            raise IntegrityError("пакет: задание не соответствует пакету")
        if not isinstance(t["chunks"], list) or task_digest(t["chunks"]) != t["sha256"]:
            raise IntegrityError("пакет: не сошлась контрольная сумма задания")
    return b


def _validate_deletion_body(b: dict, participant: str) -> dict:
    if set(b) != {"participant", "token", "items"} or b["participant"] != participant:
        raise IntegrityError("запрос на удаление: неверный состав")
    if not isinstance(b["items"], list) or len(b["items"]) > 16:
        raise IntegrityError("запрос на удаление: неверный список")
    for it in b["items"]:
        if not isinstance(it, dict) or set(it) != {"session", "task", "at"}:
            raise IntegrityError("запрос на удаление: неверный элемент")
        if it["session"] not in (0, 1, 2, 3, 4) or not isinstance(it["task"], str):
            raise IntegrityError("запрос на удаление: неверный элемент")
    return b


def open_package(path: str | Path, private_raw: bytes, max_bytes: int) -> tuple[dict, dict]:
    """Проверяет и расшифровывает пакет экспериментатором.

    Returns:
        (заголовок, тело).

    Raises:
        IntegrityError: при подмене, повреждении, неверной структуре.
    """
    p = Path(path)
    if p.stat().st_size > max_bytes:
        raise IntegrityError("пакет: превышен допустимый размер")
    data = p.read_bytes()
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 4:
        raise IntegrityError("пакет: неверная сигнатура")
    pos = len(MAGIC)
    (hlen,) = struct.unpack(">I", data[pos:pos + 4])
    pos += 4
    if hlen > MAX_HEADER_BYTES or pos + hlen > len(data):
        raise IntegrityError("пакет: неверная длина заголовка")
    hraw = data[pos:pos + hlen]
    try:
        header = json.loads(hraw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError("пакет: заголовок не разобран") from exc
    need = {"format", "version", "kind", "participant", "package_id", "created",
            "recipient", "app_version"}
    if not isinstance(header, dict) or set(header) != need:
        raise IntegrityError("пакет: неверный заголовок")
    if header["format"] != "keycollect-package" or header["version"] != PACKAGE_VERSION:
        raise IntegrityError("пакет: неподдерживаемый формат")
    if header["kind"] not in KINDS or not is_participant_id(header["participant"]):
        raise IntegrityError("пакет: неверный вид или код участника")
    if not isinstance(header["package_id"], str) or len(header["package_id"]) != 16:
        raise IntegrityError("пакет: неверный идентификатор")
    plain = unseal(private_raw, data[pos + hlen:], _AD_DOMAIN + hashlib.sha256(hraw).digest())
    try:
        body = json.loads(_decompress(plain, max_bytes * 8).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError("пакет: тело не разобрано") from exc
    if not isinstance(body, dict):
        raise IntegrityError("пакет: неверное тело")
    try:
        if len(base64.b64decode(body.get("token", ""), validate=True)) != 32:
            raise IntegrityError("пакет: неверный токен участника")
    except (ValueError, TypeError) as exc:
        raise IntegrityError("пакет: неверный токен участника") from exc
    if header["kind"] == "session":
        _validate_session_body(body, header["participant"])
    else:
        _validate_deletion_body(body, header["participant"])
    return header, body
