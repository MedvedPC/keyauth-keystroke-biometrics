"""Файл записи задания: целостность, обрыв при сбое, продолжение."""
import struct

import pytest

from keycollect.crypto import IntegrityError, new_key
from keycollect.events import CharEvent, Mark, Marker, RawKeyEvent
from keycollect.records import MAGIC, RecordWriter, read_record

MAX = 1 << 20


def header(**kw):
    h = {"format": "keycollect-record", "schema_version": 1, "participant": "P01",
         "session": 1, "task": "C1", "kind": "copy", "role": "template",
         "created": "2026-10-12T10:00:00+03:00", "capture_method": "fake", "platform": "fake",
         "texts_sha256": "0" * 64, "app_version": "0.1.0"}
    h.update(kw)
    return h


def items(n, t0=100):
    out = []
    for i in range(n):
        out.append(RawKeyEvent(True, 0x41, 0x1E, False, False, t0 + 10 * i))
        out.append(CharEvent(ord("ф"), t0 + 10 * i))
        out.append(RawKeyEvent(False, 0x41, 0x1E, False, False, t0 + 10 * i + 5))
    return out


def test_write_read_complete(tmp_path):
    k = new_key()
    p = tmp_path / "C1.kcr"
    w = RecordWriter.create(p, k, header(), MAX)
    w.append(0, 10_000_000, items(3))
    w.append(0, 10_000_000, [Marker(Mark.TASK_END, 500)], final=True)
    c = read_record(p, k, MAX)
    assert c.complete and not c.torn_tail and len(c.items()) == 10
    with pytest.raises(ValueError):
        w.append(0, 1, [])
    with pytest.raises(FileExistsError):
        RecordWriter.create(p, k, header(), MAX)


def test_wrong_key_and_header_tamper(tmp_path):
    k = new_key()
    p = tmp_path / "C1.kcr"
    w = RecordWriter.create(p, k, header(), MAX)
    w.append(0, 10_000_000, items(2))
    with pytest.raises(IntegrityError):
        read_record(p, new_key(), MAX)
    data = bytearray(p.read_bytes())
    i = data.find(b'"P01"')
    data[i + 3] = ord("2")          # подмена кода участника в открытом заголовке
    p.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        read_record(p, k, MAX)


def _frames(data: bytes):
    pos = len(MAGIC)
    (hlen,) = struct.unpack(">I", data[pos:pos + 4])
    pos += 4 + hlen
    head = data[:pos]
    frames = []
    while pos < len(data):
        clen, _ = struct.unpack(">IB", data[pos:pos + 5])
        frames.append(data[pos:pos + 5 + clen])
        pos += 5 + clen
    return head, frames


def test_reorder_and_removal_detected(tmp_path):
    k = new_key()
    p = tmp_path / "C1.kcr"
    w = RecordWriter.create(p, k, header(), MAX)
    for j in range(3):
        w.append(0, 10_000_000, items(1, 100 * j))
    head, fr = _frames(p.read_bytes())
    p.write_bytes(head + fr[1] + fr[0] + fr[2])
    with pytest.raises(IntegrityError):
        read_record(p, k, MAX)
    p.write_bytes(head + fr[0] + fr[2])
    with pytest.raises(IntegrityError):
        read_record(p, k, MAX)


def test_final_flag_cannot_be_forged_or_followed(tmp_path):
    k = new_key()
    p = tmp_path / "C1.kcr"
    w = RecordWriter.create(p, k, header(), MAX)
    w.append(0, 10_000_000, items(1))
    head, fr = _frames(p.read_bytes())
    forged = bytearray(fr[0])
    forged[4] = 1                       # выставить флаг «завершающий» без ключа
    p.write_bytes(head + bytes(forged))
    with pytest.raises(IntegrityError):
        read_record(p, k, MAX)


def test_torn_tail_and_resume(tmp_path):
    k = new_key()
    p = tmp_path / "C1.kcr"
    w = RecordWriter.create(p, k, header(), MAX)
    w.append(0, 10_000_000, items(2))
    w.append(0, 10_000_000, items(2, 1000))
    data = p.read_bytes()
    p.write_bytes(data[:-7])            # сбой посреди записи последнего блока
    c = read_record(p, k, MAX)
    assert c.torn_tail and not c.complete and len(c.chunks) == 1
    w2, c2 = RecordWriter.resume(p, k, MAX)
    w2.append(1, 10_000_000, items(1, 5000))
    w2.append(1, 10_000_000, [], final=True)
    c3 = read_record(p, k, MAX)
    assert c3.complete and not c3.torn_tail and [ch.seg for ch in c3.chunks] == [0, 1, 1]
    with pytest.raises(IntegrityError):
        RecordWriter.resume(p, k, MAX)      # завершённую запись продолжить нельзя


def test_size_limits(tmp_path):
    k = new_key()
    p = tmp_path / "C1.kcr"
    w = RecordWriter.create(p, k, header(), 2048)
    with pytest.raises(ValueError):
        w.append(0, 10_000_000, items(100))
    with pytest.raises(ValueError):
        RecordWriter.create(tmp_path / "x.kcr", k, header(kind="other"), MAX)
    with pytest.raises(ValueError):
        RecordWriter.create(tmp_path / "y.kcr", k, header(capture_method="hook"), MAX)
