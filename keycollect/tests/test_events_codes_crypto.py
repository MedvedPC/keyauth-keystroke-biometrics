"""Разбор сообщений окна, элементы записи, коды участников, криптография."""
import pytest

from keycollect.codes import is_participant_id, make_code, parse_code
from keycollect.crypto import (IntegrityError, aead_decrypt, aead_encrypt, derive_subkey,
                               new_key, seal, unseal, x25519_generate)
from keycollect.events import CharEvent, Mark, Marker, RawKeyEvent, decode_item, encode_item
from keycollect.msgdecode import (WM_CHAR, WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN, WM_SYSKEYUP,
                                  decode_key_message, make_lparam)


def test_decode_keydown_fields():
    ev = decode_key_message(WM_KEYDOWN, 0x41, make_lparam(0x1E), 123)
    assert ev == RawKeyEvent(True, 0x41, 0x1E, False, False, 123)


def test_decode_autorepeat_and_extended():
    ev = decode_key_message(WM_KEYDOWN, 0x25, make_lparam(0x4B, extended=True, previous=True), 5)
    assert ev.repeat and ev.extended and ev.scan == 0x4B
    up = decode_key_message(WM_KEYUP, 0x25, make_lparam(0x4B, extended=True, previous=True,
                                                         release=True), 6)
    assert not up.is_down and not up.repeat and up.extended


def test_decode_sys_and_char_and_other():
    assert decode_key_message(WM_SYSKEYDOWN, 0x12, make_lparam(0x38), 1).is_down
    assert not decode_key_message(WM_SYSKEYUP, 0x12, make_lparam(0x38, release=True), 2).is_down
    assert decode_key_message(WM_CHAR, ord("ж"), 1, 3) == CharEvent(ord("ж"), 3)
    assert decode_key_message(0x0200, 0, 0, 4) is None
    # отрицательный lParam (как знаковое число в ctypes) разбирается корректно
    neg = make_lparam(0x2A, previous=True, release=True) - (1 << 32)
    assert decode_key_message(WM_KEYUP, 0x10, neg, 7).scan == 0x2A


def test_item_roundtrip_and_validation():
    items = [RawKeyEvent(True, 0x41, 0x1E, False, True, 10), CharEvent(1078, 11),
             Marker(Mark.TEXT, 12, {"par": 0, "text": "абв"}), Marker(Mark.TASK_START, 1),
             Marker(Mark.PROGRESS, 3, {"active_ms": 5, "par": 1, "phase": "typing"})]
    for it in items:
        assert decode_item(encode_item(it)) == it
    for bad in (["d", 300, 0, 0, 0, 1], ["d", 1, 0, 2, 0, 1], ["u", 1, 0, 0, 0, -1],
                ["c", 70000, 1], ["m", "nope", 1, None], ["m", "task_start", 1, 5],
                ["m", "text", 1, {"par": 0}], ["x"], "d", [], ["d", 1, 0, False, 0, 1]):
        with pytest.raises(ValueError):
            decode_item(bad)


def test_participant_codes():
    codes = [make_code(n) for n in range(1, 100)]
    assert codes[6] == "P07-" + codes[6][-1]
    for n, c in enumerate(codes, start=1):
        assert parse_code(c) == f"P{n:02d}"
    assert parse_code(" р07-" + codes[6][-1]) == "P07"       # кириллическая «р»
    for bad in ("P07", "P7-1", "X07-1", "P00-0", "", "P07-" + str((int(codes[6][-1]) + 1) % 10)):
        with pytest.raises(ValueError):
            parse_code(bad)
    with pytest.raises(ValueError):
        make_code(100)
    assert is_participant_id("P15") and not is_participant_id("P00") and not is_participant_id(7)


def test_aead_binding():
    k = new_key()
    blob = aead_encrypt(k, b"data", b"ad1")
    assert aead_decrypt(k, blob, b"ad1") == b"data"
    with pytest.raises(IntegrityError):
        aead_decrypt(k, blob, b"ad2")
    with pytest.raises(IntegrityError):
        aead_decrypt(new_key(), blob, b"ad1")
    with pytest.raises(IntegrityError):
        aead_decrypt(k, blob[:-1] + bytes([blob[-1] ^ 1]), b"ad1")
    assert derive_subkey(k, "a") != derive_subkey(k, "b")


def test_seal_unseal():
    priv, pub = x25519_generate()
    blob = seal(pub, b"secret", b"hdr")
    assert unseal(priv, blob, b"hdr") == b"secret"
    other, _ = x25519_generate()
    with pytest.raises(IntegrityError):
        unseal(other, blob, b"hdr")
    with pytest.raises(IntegrityError):
        unseal(priv, blob, b"other")
    with pytest.raises(IntegrityError):
        unseal(priv, b"short", b"hdr")
