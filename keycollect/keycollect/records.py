"""Файл записи задания (.kcr): заголовок и шифрованные блоки.

Формат:
    MAGIC (8 байт) | длина заголовка (uint32 BE) | заголовок JSON |
    блок_0 | блок_1 | ...
    блок = длина (uint32 BE) | флаги (1 байт, бит 0 — завершающий) | AES-256-GCM

Заголовок не шифруется (код участника, задание, частота QPC, способ захвата —
без набранного текста и кодов клавиш), но аутентифицирован: SHA-256 заголовка
входит в associated data каждого блока вместе с номером блока и флагами.
Поэтому подмена заголовка, перестановка, удаление или вставка блока
обнаруживаются. Блоки дописываются по мере набора (раз в flush_interval_s или
каждые flush_max_events событий) с fsync, поэтому при сбое теряется не больше
одного блока. Обрыв в конце файла (неполный блок) считается следствием сбоя:
при продолжении задания хвост отрезается. Отсутствие завершающего блока
означает прерванное задание.

Запись текста и кодов клавиш выполняется осознанно и только здесь
(правило keycollect-raw-write-only-in-store).
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
from dataclasses import dataclass, field
from pathlib import Path

from .crypto import IntegrityError, aead_decrypt, aead_encrypt
from .events import Item, decode_item, encode_item

MAGIC = b"KCREC01\n"
SCHEMA_VERSION = 1
_AD_DOMAIN = b"keycollect/record/v1\x00"
_FLAG_FINAL = 0x01
MAX_HEADER_BYTES = 8192
MAX_CHUNK_BYTES = 4 * 1024 * 1024
HEADER_FIELDS = {
    "format", "schema_version", "participant", "session", "task", "kind", "role",
    "created", "capture_method", "platform", "texts_sha256", "app_version",
}


@dataclass
class Chunk:
    seg: int
    freq: int
    items: list[Item]


@dataclass
class RecordContent:
    """Содержимое файла записи после проверки."""
    header: dict
    chunks: list[Chunk] = field(default_factory=list)
    complete: bool = False
    torn_tail: bool = False
    valid_length: int = 0

    def items(self) -> list[tuple[int, int, Item]]:
        """Все элементы в порядке записи: (сегмент, частота QPC, элемент)."""
        return [(c.seg, c.freq, it) for c in self.chunks for it in c.items]

    @property
    def last_segment(self) -> int:
        return self.chunks[-1].seg if self.chunks else 0


def validate_header(header: object) -> dict:
    """Проверяет заголовок записи (состав и типы полей)."""
    if not isinstance(header, dict) or set(header) != HEADER_FIELDS:
        raise ValueError("запись: неверный состав заголовка")
    if header["format"] != "keycollect-record" or header["schema_version"] != SCHEMA_VERSION:
        raise ValueError("запись: неподдерживаемый формат")
    for name in ("participant", "task", "kind", "role", "created", "capture_method",
                 "platform", "texts_sha256", "app_version"):
        if not isinstance(header[name], str) or not 0 < len(header[name]) <= 128:
            raise ValueError(f"запись: неверное поле заголовка {name}")
    s = header["session"]
    if isinstance(s, bool) or s not in (1, 2, 3, 4):
        raise ValueError("запись: неверная сессия")
    if header["kind"] not in ("copy", "retell"):
        raise ValueError("запись: неверный вид задания")
    if header["capture_method"] not in ("subclass", "tk", "fake"):
        raise ValueError("запись: неверный способ захвата")
    return header


def _header_bytes(header: dict) -> bytes:
    return json.dumps(header, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _ad(header_hash: bytes, index: int, flags: int) -> bytes:
    return _AD_DOMAIN + header_hash + struct.pack(">IB", index, flags)


def _encode_chunk(seg: int, freq: int, items: list[Item]) -> bytes:
    body = {"seg": seg, "freq": freq, "items": [encode_item(i) for i in items]}
    return json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _decode_chunk(raw: bytes) -> Chunk:
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError("запись: блок не разобран") from exc
    if not isinstance(body, dict) or set(body) != {"seg", "freq", "items"}:
        raise IntegrityError("запись: неверная структура блока")
    seg, freq, items = body["seg"], body["freq"], body["items"]
    if isinstance(seg, bool) or not isinstance(seg, int) or not 0 <= seg <= 1000:
        raise IntegrityError("запись: неверный номер сегмента")
    if isinstance(freq, bool) or not isinstance(freq, int) or not 1 <= freq <= 10**12:
        raise IntegrityError("запись: неверная частота часов")
    if not isinstance(items, list):
        raise IntegrityError("запись: неверный список элементов")
    try:
        return Chunk(seg, freq, [decode_item(i) for i in items])
    except ValueError as exc:
        raise IntegrityError("запись: неверный элемент") from exc


def read_record(path: str | Path, key: bytes, max_bytes: int) -> RecordContent:
    """Читает и проверяет файл записи.

    Неполный последний блок (обрыв при сбое) не считается нарушением
    целостности: содержимое до него возвращается с torn_tail=True.

    Raises:
        IntegrityError: при подмене заголовка или блоков, данных после
            завершающего блока, превышении размера.
    """
    p = Path(path)
    size = p.stat().st_size
    if size > max_bytes:
        raise IntegrityError("запись: превышен допустимый размер файла")
    data = p.read_bytes()
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 4:
        raise IntegrityError("запись: неверная сигнатура файла")
    pos = len(MAGIC)
    (hlen,) = struct.unpack(">I", data[pos:pos + 4])
    pos += 4
    if hlen > MAX_HEADER_BYTES or pos + hlen > len(data):
        raise IntegrityError("запись: неверная длина заголовка")
    hraw = data[pos:pos + hlen]
    pos += hlen
    try:
        header = validate_header(json.loads(hraw.decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise IntegrityError("запись: заголовок не разобран") from exc
    hhash = hashlib.sha256(hraw).digest()

    content = RecordContent(header=header, valid_length=pos)
    index = 0
    while pos < len(data):
        if content.complete:
            raise IntegrityError("запись: данные после завершающего блока")
        if pos + 5 > len(data):
            content.torn_tail = True
            break
        clen, flags = struct.unpack(">IB", data[pos:pos + 5])
        if clen > MAX_CHUNK_BYTES or flags & ~_FLAG_FINAL:
            raise IntegrityError("запись: неверный заголовок блока")
        if pos + 5 + clen > len(data):
            content.torn_tail = True
            break
        blob = data[pos + 5:pos + 5 + clen]
        plain = aead_decrypt(key, blob, _ad(hhash, index, flags))
        content.chunks.append(_decode_chunk(plain))
        content.complete = bool(flags & _FLAG_FINAL)
        index += 1
        pos += 5 + clen
        content.valid_length = pos
    return content


class RecordWriter:
    """Дописывает шифрованные блоки в файл записи задания."""

    def __init__(self, path: Path, key: bytes, header: dict, next_index: int,
                 max_bytes: int) -> None:
        self._path = path
        self._key = key
        self._hraw = _header_bytes(header)
        self._hhash = hashlib.sha256(self._hraw).digest()
        self._index = next_index
        self._max_bytes = max_bytes
        self._closed = False
        self.header = header

    @classmethod
    def create(cls, path: str | Path, key: bytes, header: dict,
               max_bytes: int) -> "RecordWriter":
        """Создаёт новый файл записи (ошибка, если файл уже существует)."""
        p = Path(path)
        validate_header(header)
        hraw = _header_bytes(header)
        if len(hraw) > MAX_HEADER_BYTES:
            raise ValueError("запись: заголовок слишком большой")
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(MAGIC + struct.pack(">I", len(hraw)) + hraw)
            fh.flush()
            os.fsync(fh.fileno())
        return cls(p, key, header, 0, max_bytes)

    @classmethod
    def resume(cls, path: str | Path, key: bytes,
               max_bytes: int) -> tuple["RecordWriter", RecordContent]:
        """Открывает прерванную запись для продолжения; обрезает оборванный хвост.

        Raises:
            IntegrityError: если запись повреждена или уже завершена.
        """
        p = Path(path)
        content = read_record(p, key, max_bytes)
        if content.complete:
            raise IntegrityError("запись уже завершена")
        if content.torn_tail:
            with open(p, "r+b") as fh:
                fh.truncate(content.valid_length)
                fh.flush()
                os.fsync(fh.fileno())
        return cls(p, key, content.header, len(content.chunks), max_bytes), content

    def append(self, seg: int, freq: int, items: list[Item], final: bool = False) -> None:
        """Шифрует и дописывает блок; final=True завершает запись."""
        if self._closed:
            raise ValueError("запись закрыта")
        flags = _FLAG_FINAL if final else 0
        blob = aead_encrypt(self._key, _encode_chunk(seg, freq, items),
                            _ad(self._hhash, self._index, flags))
        if len(blob) > MAX_CHUNK_BYTES:
            raise ValueError("запись: блок слишком большой")
        frame = struct.pack(">IB", len(blob), flags) + blob
        if self._path.stat().st_size + len(frame) > self._max_bytes:
            raise ValueError("запись: превышен допустимый размер файла")
        with open(self._path, "ab") as fh:
            fh.write(frame)
            fh.flush()
            os.fsync(fh.fileno())
        self._index += 1
        if final:
            self._closed = True

    @property
    def closed(self) -> bool:
        return self._closed
