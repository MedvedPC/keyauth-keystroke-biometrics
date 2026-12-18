"""Загрузка и проверка texts.json (schema_version 1).

Структура: разминка warmup (W0, без записи), списки copy (переписывание,
абзацы) и retell (пересказ, один отрывок). В каждой сессии 1..4 — ровно одно
задание каждого вида. В текстах допускаются только кириллица без «ё»,
цифры, пробел и знаки . , : ; - ! ? ( ) — без латиницы, кавычек «» и длинных
тире (решение project_context.md).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

RESOURCES = Path(__file__).resolve().parent / "resources"
SCHEMA_VERSION = 1
MAX_TEXTS_BYTES = 256 * 1024
MAX_PARAGRAPH_LEN = 2000
MAX_TITLE_LEN = 100
ROLES = ("template", "test")
SESSIONS = (1, 2, 3, 4)
_ALLOWED_RE = re.compile(r"^[а-яА-Я0-9 .,:;\-!?()]+$")
_ID_RE = re.compile(r"^[A-Z][0-9]{1,2}$")


class TextsError(ValueError):
    """Ошибка структуры или содержимого texts.json."""


@dataclass(frozen=True)
class CopyText:
    id: str
    session: int
    role: str
    title: str
    paragraphs: tuple[str, ...]


@dataclass(frozen=True)
class RetellText:
    id: str
    session: int
    role: str
    title: str
    text: str


@dataclass(frozen=True)
class TextSet:
    """Проверенный набор текстов и SHA-256 исходного файла."""
    warmup_id: str
    warmup_title: str
    warmup_paragraphs: tuple[str, ...]
    copy: dict[int, CopyText]
    retell: dict[int, RetellText]
    sha256: str

    def task_ids(self) -> set[str]:
        return {c.id for c in self.copy.values()} | {r.id for r in self.retell.values()}


def _str(obj: dict, key: str, where: str, max_len: int) -> str:
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TextsError(f"{where}.{key}: ожидается непустая строка")
    if len(value) > max_len:
        raise TextsError(f"{where}.{key}: длиннее {max_len} символов")
    return value


def _check_text(value: str, where: str) -> None:
    if not _ALLOWED_RE.match(value):
        raise TextsError(f"{where}: недопустимые символы (разрешены кириллица без ё, "
                         "цифры, пробел и . , : ; - ! ? ( ))")
    if "  " in value or value != value.strip():
        raise TextsError(f"{where}: лишние пробелы")


def _check_keys(obj: dict, allowed: set[str], where: str) -> None:
    extra = set(obj) - allowed
    if extra:
        raise TextsError(f"{where}: неизвестные поля {sorted(extra)}")


def _common(obj: object, where: str, allowed: set[str]) -> tuple[dict, str, int, str, str]:
    if not isinstance(obj, dict):
        raise TextsError(f"{where}: ожидается объект")
    _check_keys(obj, allowed, where)
    tid = _str(obj, "id", where, 3)
    if not _ID_RE.match(tid):
        raise TextsError(f"{where}.id: неверный формат")
    session = obj.get("session")
    if isinstance(session, bool) or session not in SESSIONS:
        raise TextsError(f"{where}.session: ожидается 1..4")
    role = obj.get("role")
    if role not in ROLES:
        raise TextsError(f"{where}.role: ожидается template или test")
    title = _str(obj, "title", where, MAX_TITLE_LEN)
    return obj, tid, session, role, title


def parse_texts(raw: bytes) -> TextSet:
    """Проверяет содержимое texts.json и возвращает TextSet.

    Raises:
        TextsError: при любом нарушении схемы или содержимого.
    """
    if len(raw) > MAX_TEXTS_BYTES:
        raise TextsError("texts.json: файл слишком большой")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TextsError("texts.json: неверный JSON") from exc
    if not isinstance(data, dict):
        raise TextsError("texts.json: ожидается объект")
    _check_keys(data, {"schema_version", "warmup", "copy", "retell"}, "texts")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise TextsError(f"texts.schema_version: ожидается {SCHEMA_VERSION}")

    warm = data.get("warmup")
    if not isinstance(warm, dict):
        raise TextsError("texts.warmup: ожидается объект")
    _check_keys(warm, {"id", "title", "paragraphs"}, "warmup")
    warm_id = _str(warm, "id", "warmup", 3)
    warm_title = _str(warm, "title", "warmup", MAX_TITLE_LEN)
    warm_pars = warm.get("paragraphs")
    if not isinstance(warm_pars, list) or not warm_pars:
        raise TextsError("warmup.paragraphs: ожидается непустой список")

    ids: set[str] = {warm_id}
    copy: dict[int, CopyText] = {}
    retell: dict[int, RetellText] = {}

    for kind in ("copy", "retell"):
        items = data.get(kind)
        if not isinstance(items, list) or len(items) != len(SESSIONS):
            raise TextsError(f"texts.{kind}: ожидается {len(SESSIONS)} задания")
        for i, item in enumerate(items):
            where = f"{kind}[{i}]"
            if kind == "copy":
                obj, tid, session, role, title = _common(
                    item, where, {"id", "session", "role", "title", "paragraphs"})
                pars = obj.get("paragraphs")
                if not isinstance(pars, list) or not 1 <= len(pars) <= 10:
                    raise TextsError(f"{where}.paragraphs: ожидается 1..10 абзацев")
                checked = []
                for j, p in enumerate(pars):
                    if not isinstance(p, str) or not 1 <= len(p) <= MAX_PARAGRAPH_LEN:
                        raise TextsError(f"{where}.paragraphs[{j}]: неверная строка")
                    _check_text(p, f"{where}.paragraphs[{j}]")
                    checked.append(p)
                if session in copy:
                    raise TextsError(f"{where}: повтор сессии {session}")
                copy[session] = CopyText(tid, session, role, title, tuple(checked))
            else:
                obj, tid, session, role, title = _common(
                    item, where, {"id", "session", "role", "title", "text"})
                text = _str(obj, "text", where, MAX_PARAGRAPH_LEN * 2)
                _check_text(text, f"{where}.text")
                if session in retell:
                    raise TextsError(f"{where}: повтор сессии {session}")
                retell[session] = RetellText(tid, session, role, title, text)
            if tid in ids:
                raise TextsError(f"{where}.id: повтор идентификатора {tid}")
            ids.add(tid)
            _check_text(title, f"{where}.title")

    for j, p in enumerate(warm_pars):
        if not isinstance(p, str) or not 1 <= len(p) <= MAX_PARAGRAPH_LEN:
            raise TextsError(f"warmup.paragraphs[{j}]: неверная строка")
        _check_text(p, f"warmup.paragraphs[{j}]")
    for s in SESSIONS:
        if copy[s].role != retell[s].role:
            raise TextsError(f"сессия {s}: роли переписывания и пересказа различаются")

    return TextSet(warm_id, warm_title, tuple(warm_pars), copy, retell,
                   hashlib.sha256(raw).hexdigest())


def load_texts(path: str | Path | None = None) -> TextSet:
    """Читает texts.json: указанный файл или встроенный в пакет."""
    if path:
        p = Path(path)
        if p.stat().st_size > MAX_TEXTS_BYTES:
            raise TextsError("texts.json: файл слишком большой")
        raw = p.read_bytes()
    else:
        raw = (RESOURCES / "texts.json").read_bytes()
    return parse_texts(raw)
