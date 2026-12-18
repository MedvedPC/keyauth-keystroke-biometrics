"""Выпуск и приём шаблонов и политик; запечатывание в кэш станции.

Сервер: issue_template / issue_policy — подписанный артефакт (envelope).
Станция при получении: open_template / open_policy — проверка подписи,
структуры, привязки (пользователь, станция, режим) и монотонности версии
(защита от отката). В кэше хранится подписанный артефакт, зашифрованный
AES-256-GCM ключом кэша (DPAPI в контексте службы); associated data —
идентификатор пользователя, режим, версия и идентификатор станции, поэтому
блок кэша нельзя незаметно перенести на другую запись. При загрузке из
кэша подпись проверяется повторно.
"""
from __future__ import annotations

import struct

from ..model.policy import Policy
from ..model.template import Template
from .envelope import sign_artifact, verify_artifact
from .errors import BindingError, FormatError, RollbackError
from .interface import AeadCipher, Signer, Verifier

_AD_CONTEXT = b"keyauth/cache/v1\x00"


# --------------------------------------------------------------------------
# Сервер: выпуск
# --------------------------------------------------------------------------

def issue_template(template: Template, signer: Signer, private_key: bytes) -> bytes:
    template.validate()
    return sign_artifact("template", template.to_dict(), signer, private_key)


def issue_policy(policy: Policy, signer: Signer, private_key: bytes) -> bytes:
    return sign_artifact("policy", policy.to_dict(), signer, private_key)


# --------------------------------------------------------------------------
# Станция: приём
# --------------------------------------------------------------------------

def check_version(new_version: int, accepted_version: int | None) -> None:
    """Защита от отката: версия не может быть ниже ранее принятой."""
    if accepted_version is not None and new_version < accepted_version:
        raise RollbackError(f"версия {new_version} ниже принятой ранее {accepted_version}")


def open_template(blob: bytes, verifier: Verifier, public_key: bytes, *,
                  user_id: str, station_id: str, mode: str,
                  accepted_version: int | None) -> Template:
    """Проверяет и разбирает подписанный шаблон."""
    payload = verify_artifact(blob, "template", verifier, public_key)
    try:
        template = Template.from_dict(payload)
    except ValueError as exc:
        raise FormatError(f"некорректный шаблон: {exc}") from exc
    if (template.user_id, template.station_id, template.mode) != (user_id, station_id, mode):
        raise BindingError("шаблон выпущен для другого пользователя, станции или режима")
    check_version(template.version, accepted_version)
    return template


def open_policy(blob: bytes, verifier: Verifier, public_key: bytes, *,
                accepted_version: int | None) -> Policy:
    """Проверяет и разбирает подписанную политику."""
    payload = verify_artifact(blob, "policy", verifier, public_key)
    try:
        policy = Policy.from_dict(payload)
    except (ValueError, TypeError) as exc:
        raise FormatError(f"некорректная политика: {exc}") from exc
    check_version(policy.version, accepted_version)
    return policy


# --------------------------------------------------------------------------
# Кэш станции
# --------------------------------------------------------------------------

def _encode_fields(*items: str | int) -> bytes:
    """Однозначное кодирование полей AD: строка — длина(4 байта)+UTF-8,
    число — 8 байт без знака (big-endian)."""
    out = bytearray(_AD_CONTEXT)
    for item in items:
        if isinstance(item, str):
            raw = item.encode("utf-8")
            out += b"s" + struct.pack(">I", len(raw)) + raw
        elif isinstance(item, int) and not isinstance(item, bool) and item >= 0:
            out += b"i" + struct.pack(">Q", item)
        else:
            raise ValueError("поле AD: ожидается строка или неотрицательное целое")
    return bytes(out)


def template_associated_data(user_id: str, mode: str, version: int, station_id: str) -> bytes:
    return _encode_fields("template", user_id, mode, version, station_id)


def policy_associated_data(version: int, station_id: str) -> bytes:
    return _encode_fields("policy", version, station_id)


def seal(cipher: AeadCipher, key: bytes, signed_blob: bytes, associated_data: bytes) -> bytes:
    """Шифрование подписанного артефакта для записи в кэш."""
    return cipher.encrypt(key, signed_blob, associated_data)


def unseal(cipher: AeadCipher, key: bytes, sealed: bytes, associated_data: bytes) -> bytes:
    """Расшифрование блока кэша; IntegrityError при нарушении целостности."""
    return cipher.decrypt(key, sealed, associated_data)
