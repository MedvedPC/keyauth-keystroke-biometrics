"""Текст согласия участника и отметка о его принятии.

Программа показывает текст согласия и записывает в профиль версию, SHA-256
текста и время принятия. Подписанный бумажный бланк (или его скан) участник
передаёт экспериментатору; без него экспериментатор пакеты не импортирует.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from .texts import RESOURCES

MAX_CONSENT_BYTES = 64 * 1024


def load_consent(path: str | Path | None = None) -> tuple[str, str]:
    """Текст согласия (встроенный или из файла) и его SHA-256."""
    if path:
        p = Path(path)
        if p.stat().st_size > MAX_CONSENT_BYTES:
            raise ValueError("текст согласия: файл слишком большой")
        raw = p.read_bytes()
    else:
        raw = (RESOURCES / "consent_ru.md").read_bytes()
    if len(raw) > MAX_CONSENT_BYTES:
        raise ValueError("текст согласия: файл слишком большой")
    return raw.decode("utf-8"), hashlib.sha256(raw).hexdigest()


def consent_record(version: str, sha256: str, accepted_at: str) -> dict:
    """Отметка о принятии согласия для профиля участника."""
    return {"version": version, "sha256": sha256, "accepted_at": accepted_at}
