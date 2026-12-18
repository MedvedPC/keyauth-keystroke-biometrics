"""Протокол обмена процесса экрана проверки со службой (безопасный режим).

Экран проверки — отдельный процесс. В безопасном режиме он запускается на
текущем рабочем столе и обменивается со службой JSON-строками через стандартные
потоки ввода-вывода: служба присылает запрос, экран возвращает пароль и
тайминги, служба — решение. Пароль не журналируется и не покидает локальный
канал.

Формат — по одной JSON-строке в каждую сторону; размер строки ограничен.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import BinaryIO, Iterable

MAX_LINE_BYTES = 64 * 1024


class ProtocolError(ValueError):
    """Некорректное сообщение канала экрана проверки."""


@dataclass(frozen=True)
class ScreenRequest:
    username: str
    attempt: int = 1
    max_attempts: int = 3

    def validate(self) -> None:
        if not isinstance(self.username, str) or not 0 < len(self.username) <= 256:
            raise ProtocolError("username: ожидается строка 1..256")
        if not 1 <= self.attempt <= self.max_attempts <= 10:
            raise ProtocolError("attempt/max_attempts: ожидается 1 <= attempt <= max_attempts <= 10")


@dataclass(frozen=True)
class ScreenResponse:
    password: str
    key_times: list[list[float]]
    defect: bool = False
    injected: bool = False

    def validate(self) -> None:
        if not isinstance(self.password, str) or not 0 < len(self.password) <= 256:
            raise ProtocolError("секрет: ожидается строка 1..256")
        if not isinstance(self.key_times, list) or len(self.key_times) > 256:
            raise ProtocolError("тайминги: ожидается список")
        for item in self.key_times:
            if (not isinstance(item, list) or len(item) != 2
                    or not all(isinstance(v, (int, float)) for v in item)):
                raise ProtocolError("тайминги: ожидается [[down, up], ...]")
            down, up = float(item[0]), float(item[1])
            if not (down >= 0 and up > down):
                raise ProtocolError("тайминги: up должен быть больше down")
        if not isinstance(self.defect, bool) or not isinstance(self.injected, bool):
            raise ProtocolError("defect/injected: ожидается bool")


@dataclass(frozen=True)
class ScreenDecision:
    accepted: bool
    message: str = ""

    def validate(self) -> None:
        if not isinstance(self.accepted, bool):
            raise ProtocolError("accepted: ожидается bool")
        if not isinstance(self.message, str) or len(self.message) > 512:
            raise ProtocolError("message: ожидается строка до 512 символов")


def encode(message: ScreenRequest | ScreenResponse | ScreenDecision) -> bytes:
    """Сериализует сообщение в одну JSON-строку UTF-8 с переводом строки."""
    if not isinstance(message, (ScreenRequest, ScreenResponse, ScreenDecision)):
        raise ProtocolError("неизвестный тип сообщения")
    message.validate()
    data = asdict(message)
    data["type"] = {
        ScreenRequest: "request",
        ScreenResponse: "response",
        ScreenDecision: "decision",
    }[type(message)]
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(raw) > MAX_LINE_BYTES:
        raise ProtocolError("сообщение слишком большое")
    return raw


def decode(line: bytes | str) -> ScreenRequest | ScreenResponse | ScreenDecision:
    """Разбирает одну JSON-строку; тип определяется полем ``type``."""
    if isinstance(line, bytes):
        if len(line) > MAX_LINE_BYTES:
            raise ProtocolError("сообщение слишком большое")
        try:
            text = line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ProtocolError("сообщение не в UTF-8") from exc
    else:
        text = line
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ProtocolError("сообщение не разобрано") from exc
    if not isinstance(data, dict):
        raise ProtocolError("ожидается JSON-объект")
    kind = data.pop("type", None)
    try:
        if kind == "request":
            msg = ScreenRequest(**data)
        elif kind == "response":
            msg = ScreenResponse(**data)
        elif kind == "decision":
            msg = ScreenDecision(**data)
        else:
            raise ProtocolError("неизвестный тип сообщения")
    except TypeError as exc:
        raise ProtocolError("неверный состав сообщения") from exc
    msg.validate()
    return msg


def write_message(out: BinaryIO, message: ScreenRequest | ScreenResponse | ScreenDecision) -> None:
    out.write(encode(message))
    out.flush()


def read_message(inp: BinaryIO) -> ScreenRequest | ScreenResponse | ScreenDecision:
    line = inp.readline(MAX_LINE_BYTES + 1)
    if not line:
        raise ProtocolError("канал закрыт")
    if len(line) > MAX_LINE_BYTES:
        raise ProtocolError("сообщение слишком большое")
    return decode(line)
