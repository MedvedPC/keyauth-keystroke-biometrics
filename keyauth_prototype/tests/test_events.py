"""Тесты события клавиатуры и кольцевого буфера."""
import dataclasses

import pytest

from keyauth.events import KeyEvent, RingBuffer
from keyauth.keyclasses import KeyClass


def test_key_event_has_no_key_code_field():
    # Гарантия приватности: наружу из обработчика хука код клавиши не выходит.
    # В KeyEvent допустимы только эти поля; поля кода/VK быть не должно.
    names = {f.name for f in dataclasses.fields(KeyEvent)}
    assert names == {"key_class", "is_down", "t", "injected"}


def test_key_event_is_frozen():
    ev = KeyEvent(KeyClass.ENTER, False, 0.0)
    with pytest.raises(dataclasses.FrozenInstanceError):
        ev.t = 2.0  # type: ignore[misc]


def test_ring_buffer_basic_drain():
    buf = RingBuffer(4)
    for i in range(3):
        buf.push(KeyEvent(KeyClass.DIGIT, True, float(i)))
    assert len(buf) == 3
    assert buf.overflowed is False
    items = buf.drain()
    assert len(items) == 3
    assert len(buf) == 0            # после drain буфер затёрт
    assert [e.t for e in items] == [0.0, 1.0, 2.0]


def test_ring_buffer_overflow_sets_flag():
    buf = RingBuffer(3)
    for i in range(4):              # на один больше ёмкости
        buf.push(KeyEvent(KeyClass.OTHER, True, float(i)))
    assert buf.overflowed is True   # на станции это инцидент безопасности
    assert len(buf) == 3
    items = buf.drain()
    # Самый старый элемент (t=0.0) вытеснен, остались последние три.
    assert [e.t for e in items] == [1.0, 2.0, 3.0]


def test_ring_buffer_rejects_nonpositive_capacity():
    with pytest.raises(ValueError):
        RingBuffer(0)
