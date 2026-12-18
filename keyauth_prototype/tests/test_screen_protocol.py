"""Протокол канала экрана проверки: кодирование, разбор, ошибки."""
import io

import pytest

from keyauth.platform_.windows.screen_protocol import (
    MAX_LINE_BYTES,
    ProtocolError,
    ScreenDecision,
    ScreenRequest,
    ScreenResponse,
    decode,
    encode,
    read_message,
    write_message,
)


def test_roundtrip_request_response_decision():
    req = ScreenRequest("user", 2, 3)
    assert decode(encode(req)) == req
    resp = ScreenResponse("secret", [[1.0, 1.1], [1.2, 1.3]])
    assert decode(encode(resp)) == resp
    injected = ScreenResponse("secret", [[1.0, 1.1]], injected=True)
    assert decode(encode(injected)) == injected
    dec = ScreenDecision(True, "ok")
    assert decode(encode(dec)) == dec


def test_stream_roundtrip():
    buf = io.BytesIO()
    write_message(buf, ScreenRequest("u"))
    write_message(buf, ScreenDecision(False, "no"))
    buf.seek(0)
    assert read_message(buf) == ScreenRequest("u")
    assert read_message(buf) == ScreenDecision(False, "no")
    with pytest.raises(ProtocolError):
        read_message(buf)


@pytest.mark.parametrize("line", [
    b"",
    b"{}\n",
    b"not-json\n",
    b'{"type":"request","username":"","attempt":1,"max_attempts":3}\n',
    b'{"type":"request","username":"u","attempt":5,"max_attempts":3}\n',
    b'{"type":"response","password":"x","key_times":[[1.0,0.5]]}\n',
    b'{"type":"response","password":"x","key_times":[[1.0]]}\n',
    b'{"type":"unknown"}\n',
])
def test_bad_messages(line):
    with pytest.raises(ProtocolError):
        decode(line)


def test_too_long_message():
    with pytest.raises(ProtocolError):
        decode(b"{" + b"x" * MAX_LINE_BYTES + b"}\n")
