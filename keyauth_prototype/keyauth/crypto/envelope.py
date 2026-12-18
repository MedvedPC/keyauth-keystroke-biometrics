"""Подписанный артефакт: общий формат для шаблонов и политик.

Сервер сериализует содержимое в каноническом JSON (ключи отсортированы, без
пробелов, UTF-8, без NaN/Infinity) и подписывает строку
    SIGN_CONTEXT || канонический JSON {"format", "kind", "payload"}.
Префикс-контекст разделяет области применения ключа: подпись артефакта
нельзя выдать за подпись другого протокола. Поле kind не даёт выдать
подписанную политику за шаблон и наоборот.

Формат передачи — JSON-объект {"format": 1, "kind": ..., "payload": ...,
"sig": base64}. Станция сначала проверяет размер и структуру, затем подпись,
и только после этого разбирает содержимое.
"""
from __future__ import annotations

import base64
import binascii
import json

from .errors import FormatError, IntegrityError
from .interface import Signer, Verifier

FORMAT_VERSION = 1
SIGN_CONTEXT = b"keyauth/signed-artifact/v1\x00"
MAX_ARTIFACT_BYTES = 4 * 1024 * 1024   # ограничение размера входных данных
KINDS = frozenset({"template", "policy"})


def canonical_json(obj: object) -> bytes:
    """Детерминированное представление JSON для подписи."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _signed_bytes(kind: str, payload: dict) -> bytes:
    return SIGN_CONTEXT + canonical_json(
        {"format": FORMAT_VERSION, "kind": kind, "payload": payload})


def sign_artifact(kind: str, payload: dict, signer: Signer, private_key: bytes) -> bytes:
    """Выпуск подписанного артефакта (сервер)."""
    if kind not in KINDS:
        raise ValueError(f"неизвестный вид артефакта: {kind!r}")
    signature = signer.sign(private_key, _signed_bytes(kind, payload))
    blob = canonical_json({
        "format": FORMAT_VERSION,
        "kind": kind,
        "payload": payload,
        "sig": base64.b64encode(signature).decode("ascii"),
    })
    if len(blob) > MAX_ARTIFACT_BYTES:
        raise ValueError("артефакт превышает допустимый размер")
    return blob


def verify_artifact(blob: bytes, expected_kind: str, verifier: Verifier,
                    public_key: bytes) -> dict:
    """Проверка подписанного артефакта (станция). Возвращает payload.

    FormatError — структура неверна; IntegrityError — подпись не сходится
    или вид артефакта не тот.
    """
    if not isinstance(blob, (bytes, bytearray)) or len(blob) > MAX_ARTIFACT_BYTES:
        raise FormatError("артефакт отсутствует или превышает допустимый размер")
    try:
        obj = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise FormatError("артефакт не является корректным JSON") from exc
    if not (isinstance(obj, dict) and set(obj) == {"format", "kind", "payload", "sig"}):
        raise FormatError("неверная структура артефакта")
    if obj["format"] != FORMAT_VERSION or not isinstance(obj["payload"], dict):
        raise FormatError("неподдерживаемый формат артефакта")
    if not isinstance(obj["kind"], str) or not isinstance(obj["sig"], str):
        raise FormatError("неверные типы полей артефакта")
    try:
        signature = base64.b64decode(obj["sig"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FormatError("подпись не в формате base64") from exc
    try:
        signed = _signed_bytes(obj["kind"], obj["payload"])
    except ValueError as exc:   # NaN/Infinity в payload
        raise FormatError("недопустимые значения в артефакте") from exc
    if not verifier.verify(public_key, signed, signature):
        raise IntegrityError("подпись артефакта не прошла проверку")
    if obj["kind"] != expected_kind:
        raise IntegrityError(f"ожидался артефакт {expected_kind!r}, получен {obj['kind']!r}")
    return obj["payload"]
