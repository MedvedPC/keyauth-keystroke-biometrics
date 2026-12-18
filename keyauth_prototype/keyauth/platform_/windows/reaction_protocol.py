"""Протокол канала «служба — процесс реакции в сеансе пользователя».

Обмен — JSON-строками UTF-8 (по одной на сообщение) через локальный
TCP-канал 127.0.0.1 с одноразовым токеном. Типы сообщений:

- ``request``  (служба → исполнитель): username, attempt, max_attempts, timeout_s,
  desktop_left_timeout_s;
- ``response`` (исполнитель → служба): password, key_times, defect, injected
  (ответ экрана проверки, передаётся в verifier службы);
- ``decision`` (служба → исполнитель): accepted, message (решение экрану);
- ``event``    (исполнитель → служба): kind = "desktop_left" (уход со стола
  проверки) или "desktop_timeout" (отсутствие дольше тайм-аута);
- ``result``   (исполнитель → служба): leaves, timeouts, error.

Пароль и тайминги по каналу не журналируются; размер строки ограничен.
"""
from __future__ import annotations

import json
from typing import Any

MAX_LINE_BYTES = 64 * 1024


class RelayProtocolError(ValueError):
    """Некорректное сообщение канала реакции."""


def encode_message(obj: dict) -> bytes:
    if not isinstance(obj, dict) or not isinstance(obj.get("type"), str):
        raise RelayProtocolError("ожидается объект с полем type")
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(raw) > MAX_LINE_BYTES:
        raise RelayProtocolError("сообщение слишком большое")
    return raw


def write_message(stream, obj: dict) -> None:
    stream.write(encode_message(obj))
    stream.flush()


def read_message(stream) -> dict[str, Any]:
    line = stream.readline(MAX_LINE_BYTES + 1)
    if not line:
        raise EOFError("канал закрыт")
    if len(line) > MAX_LINE_BYTES:
        raise RelayProtocolError("сообщение слишком большое")
    try:
        obj = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RelayProtocolError("сообщение не разобрано") from exc
    if not isinstance(obj, dict):
        raise RelayProtocolError("ожидается JSON-объект")
    return obj
