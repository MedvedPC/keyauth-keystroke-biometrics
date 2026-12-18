"""Канал агент–служба: декодирование, квоты, инциденты."""
import numpy as np

from keyauth.events import KeyEvent
from keyauth.keyclasses import KeyClass
from keyauth.model import Policy
from keyauth.protocol.messages import MSG_SIZE, KeyMsg
from keyauth.service import AgentChannel, AuditKind, InMemoryAuditLog
from keyauth.service.channel import IncidentKind

FREQ = 10_000_000


def _channel(policy=None):
    audit = InMemoryAuditLog()
    return AgentChannel(policy or Policy(), FREQ, audit), audit


def test_valid_frames_decoded_to_events():
    ch, audit = _channel()
    ch.feed(KeyMsg(int(KeyClass.LEFT_TOP), True, False, FREQ // 10).pack())   # t=0.1 c
    ch.feed(KeyMsg(int(KeyClass.LEFT_TOP), False, False, FREQ // 5).pack())   # t=0.2 c
    events = ch.drain()
    assert [e.key_class for e in events] == [KeyClass.LEFT_TOP, KeyClass.LEFT_TOP]
    assert events[0].t == 0.1 and events[1].t == 0.2
    assert audit.count(AuditKind.CHANNEL_INCIDENT) == 0
    assert ch.drain() == []


def test_bad_frame_size_is_incident():
    ch, audit = _channel()
    ch.feed(b"\x00" * (MSG_SIZE + 1))
    assert ch.drain() == []
    assert audit.events[0].fields["incident"] == IncidentKind.BAD_FRAME.value


def test_bad_class_id_is_incident():
    ch, audit = _channel()
    frame = bytearray(KeyMsg(0, True, False, 0).pack())
    frame[1] = 200                                   # class_id вне диапазона
    ch.feed(bytes(frame))
    assert ch.drain() == []
    assert audit.events[0].fields["incident"] == IncidentKind.BAD_MESSAGE.value


def test_rate_over_human_speed_is_incident():
    policy = Policy()  # quota_max_events_per_sec = 40
    ch, audit = _channel(policy)
    for i in range(60):
        ch.feed(KeyMsg(int(KeyClass.SPACE), True, False, int(i / 100 * FREQ)).pack())  # 60 за 0.6 c
    incidents = [e for e in audit.events if e.fields.get("incident") == IncidentKind.RATE_EXCEEDED.value]
    assert incidents
    assert len(ch.drain()) == 60                     # события всё равно сохранены


def test_injected_flag_preserved():
    ch, _ = _channel()
    ch.feed(KeyMsg(int(KeyClass.ENTER), True, True, 0).pack())
    assert ch.drain()[0].injected is True
