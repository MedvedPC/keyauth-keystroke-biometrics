"""Тесты двоичного протокола канала агент–служба."""
import dataclasses
import struct

import pytest

from keyauth.keyclasses import CLASS_COUNT
from keyauth.protocol import MSG_SIZE, PROTO_VERSION, KeyMsg


def test_message_size_is_twelve_bytes():
    assert MSG_SIZE == 12


def test_message_has_no_key_code_field():
    # В протоколе нет поля кода клавиши — передаётся только класс (слой приватности 1).
    names = {f.name for f in dataclasses.fields(KeyMsg)}
    assert names == {"class_id", "is_down", "injected", "t_ticks"}


def test_roundtrip_down():
    msg = KeyMsg(class_id=6, is_down=True, injected=False, t_ticks=9_999_999_999)
    assert KeyMsg.unpack(msg.pack()) == msg


def test_roundtrip_injected_up():
    # Флаг injected (LLKHF_INJECTED) должен переживать упаковку/распаковку.
    msg = KeyMsg(class_id=3, is_down=False, injected=True, t_ticks=42)
    back = KeyMsg.unpack(msg.pack())
    assert back == msg
    assert back.injected is True
    assert back.is_down is False


def test_unpack_rejects_bad_size():
    with pytest.raises(ValueError):
        KeyMsg.unpack(b"\x00" * (MSG_SIZE - 1))


def test_unpack_rejects_class_out_of_range():
    # Служба отбрасывает сообщения с классом вне диапазона 0..CLASS_COUNT-1.
    bad = struct.pack("<BBBBQ", PROTO_VERSION, CLASS_COUNT, 0x01, 0, 7)
    with pytest.raises(ValueError):
        KeyMsg.unpack(bad)


def test_unpack_rejects_unknown_version():
    bad = struct.pack("<BBBBQ", PROTO_VERSION + 1, 0, 0x01, 0, 7)
    with pytest.raises(ValueError):
        KeyMsg.unpack(bad)
