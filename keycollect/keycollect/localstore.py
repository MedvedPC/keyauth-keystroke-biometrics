"""Локальное хранилище участника (его компьютер).

Каталог данных (по умолчанию %LOCALAPPDATA%\\keycollect, права текущего
пользователя):
    key.bin                 — ключ данных 256 бит под DPAPI учётной записи
    profile.kce             — профиль участника (AES-256-GCM)
    tasks/s<N>/<ID>.kcr     — записи заданий (records.py, AES-256-GCM)
    outbox/*.kcpkg          — пакеты для экспериментатора (зашифрованы на его ключ)

Профиль: код участника (псевдоним), случайный токен участника, отметка
согласия (версия и SHA-256 текста, время), тип клавиатуры, состояние сессий
и заданий, журнал удалений. ФИО не хранится.

Удаляются только файлы, созданные программой (известные имена в каталоге
данных), — даже если в конфигурации указан посторонний каталог.
"""
from __future__ import annotations

import base64
import datetime as _dt
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .codes import is_participant_id
from .crypto import IntegrityError, aead_decrypt, aead_encrypt, derive_subkey, new_key
from .platform_.interface import KeyProtector
from .records import RecordContent, RecordWriter, read_record

PROFILE_VERSION = 1
_PROFILE_AD = b"keycollect/profile/v1\x00"
MAX_PROFILE_BYTES = 256 * 1024
MAX_KEYBLOB_BYTES = 4096
KEYBOARD_TYPES = ("laptop", "external", "unknown")
TASK_STATES = ("interrupted", "complete", "deleted")


def now_iso() -> str:
    """Текущее время с часовым поясом (ISO 8601, секунды)."""
    return _dt.datetime.now().astimezone().replace(microsecond=0).isoformat()


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class ProfileError(ValueError):
    """Профиль участника повреждён или имеет неверную структуру."""


def _iso_or_none(v: object, what: str) -> None:
    if v is None:
        return
    if not isinstance(v, str):
        raise ProfileError(f"профиль: неверное поле {what}")
    try:
        _dt.datetime.fromisoformat(v)
    except ValueError as exc:
        raise ProfileError(f"профиль: неверная дата {what}") from exc


def validate_profile(p: object) -> dict:
    """Проверяет структуру профиля после расшифровки."""
    if not isinstance(p, dict):
        raise ProfileError("профиль: ожидается объект")
    need = {"schema_version", "participant", "token", "consent", "keyboard", "created",
            "warmup_done", "sessions", "deletions", "texts_sha256"}
    if set(p) != need:
        raise ProfileError("профиль: неверный состав полей")
    if p["schema_version"] != PROFILE_VERSION:
        raise ProfileError("профиль: неподдерживаемая версия")
    if not is_participant_id(p["participant"]):
        raise ProfileError("профиль: неверный код участника")
    try:
        if len(base64.b64decode(p["token"], validate=True)) != 32:
            raise ProfileError("профиль: неверный токен")
    except (ValueError, TypeError) as exc:
        raise ProfileError("профиль: неверный токен") from exc
    c = p["consent"]
    if not isinstance(c, dict) or set(c) != {"version", "sha256", "accepted_at"}:
        raise ProfileError("профиль: неверная отметка согласия")
    _iso_or_none(c["accepted_at"], "consent.accepted_at")
    if p["keyboard"] not in KEYBOARD_TYPES or not isinstance(p["warmup_done"], bool):
        raise ProfileError("профиль: неверные поля")
    _iso_or_none(p["created"], "created")
    if not isinstance(p["sessions"], dict) or not isinstance(p["deletions"], list):
        raise ProfileError("профиль: неверные сессии")
    for key, s in p["sessions"].items():
        if key not in ("1", "2", "3", "4") or not isinstance(s, dict):
            raise ProfileError("профиль: неверная сессия")
        if set(s) != {"started", "completed", "packages", "tasks"}:
            raise ProfileError("профиль: неверная сессия")
        _iso_or_none(s["started"], "started")
        _iso_or_none(s["completed"], "completed")
        if not isinstance(s["packages"], list) or not all(isinstance(x, str) for x in s["packages"]):
            raise ProfileError("профиль: неверный список пакетов")
        if not isinstance(s["tasks"], dict) or any(v not in TASK_STATES for v in s["tasks"].values()):
            raise ProfileError("профиль: неверное состояние задания")
    return p


@dataclass(frozen=True)
class TaskRef:
    session: int
    task: str


class LocalStore:
    """Шифрованное хранилище данных участника."""

    def __init__(self, data_dir: str | Path, protector: KeyProtector, max_record_bytes: int,
                 clock_now: Callable[[], str] = now_iso) -> None:
        self.dir = Path(data_dir)
        self._protector = protector
        self._max_record = max_record_bytes
        self._now = clock_now
        self._key: bytes | None = None
        self.profile: dict | None = None

    # --- ключ и профиль ------------------------------------------------
    @property
    def _key_path(self) -> Path:
        return self.dir / "key.bin"

    @property
    def _profile_path(self) -> Path:
        return self.dir / "profile.kce"

    @property
    def outbox(self) -> Path:
        return self.dir / "outbox"

    def exists(self) -> bool:
        return self._profile_path.is_file() and self._key_path.is_file()

    def _data_key(self) -> bytes:
        if self._key is None:
            if self._key_path.stat().st_size > MAX_KEYBLOB_BYTES:
                raise IntegrityError("ключ данных: неверный размер файла")
            key = self._protector.unprotect(self._key_path.read_bytes())
            if len(key) != 32:
                raise IntegrityError("ключ данных: неверная длина")
            self._key = key
        return self._key

    def records_key(self) -> bytes:
        return derive_subkey(self._data_key(), "records")

    def create(self, participant: str, consent: dict, keyboard: str, texts_sha256: str) -> dict:
        """Создаёт ключ данных и профиль нового участника."""
        if not is_participant_id(participant):
            raise ValueError("неверный код участника")
        if keyboard not in KEYBOARD_TYPES:
            raise ValueError("неверный тип клавиатуры")
        if self.exists():
            raise FileExistsError("профиль участника уже существует")
        key = new_key()
        atomic_write(self._key_path, self._protector.protect(key))
        self._key = key
        self.profile = validate_profile({
            "schema_version": PROFILE_VERSION,
            "participant": participant,
            "token": base64.b64encode(os.urandom(32)).decode("ascii"),
            "consent": dict(consent),
            "keyboard": keyboard,
            "created": self._now(),
            "warmup_done": False,
            "sessions": {},
            "deletions": [],
            "texts_sha256": texts_sha256,
        })
        self.save()
        return self.profile

    def load(self) -> dict:
        """Расшифровывает и проверяет профиль.

        Raises:
            IntegrityError, ProfileError: при повреждении.
        """
        if self._profile_path.stat().st_size > MAX_PROFILE_BYTES:
            raise ProfileError("профиль: файл слишком большой")
        plain = aead_decrypt(derive_subkey(self._data_key(), "profile"),
                             self._profile_path.read_bytes(), _PROFILE_AD)
        try:
            data = json.loads(plain.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProfileError("профиль: не разобран") from exc
        self.profile = validate_profile(data)
        return self.profile

    def save(self) -> None:
        if self.profile is None:
            raise ValueError("профиль не загружен")
        validate_profile(self.profile)
        blob = aead_encrypt(derive_subkey(self._data_key(), "profile"),
                            json.dumps(self.profile, ensure_ascii=False).encode("utf-8"),
                            _PROFILE_AD)
        atomic_write(self._profile_path, blob)

    @property
    def _p(self) -> dict:
        if self.profile is None:
            raise RuntimeError("профиль не загружен")
        return self.profile

    @property
    def participant(self) -> str:
        return self._p["participant"]

    def token(self) -> bytes:
        return base64.b64decode(self._p["token"])

    # --- сессии и задания ----------------------------------------------
    def session_state(self, n: int) -> dict:
        return self._p["sessions"].setdefault(
            str(n), {"started": None, "completed": None, "packages": [], "tasks": {}})

    def record_path(self, session: int, task: str) -> Path:
        if session not in (1, 2, 3, 4) or not task.isalnum() or len(task) > 3:
            raise ValueError("неверная ссылка на задание")
        return self.dir / "tasks" / f"s{session}" / f"{task}.kcr"

    def task_state(self, session: int, task: str) -> str | None:
        return self.session_state(session)["tasks"].get(task)

    def set_task_state(self, session: int, task: str, state: str) -> None:
        if state not in TASK_STATES:
            raise ValueError("неверное состояние задания")
        self.session_state(session)["tasks"][task] = state
        self.save()

    def new_task_writer(self, session: int, task: str, header: dict) -> RecordWriter:
        """Создаёт запись задания; прежняя прерванная запись удаляется."""
        path = self.record_path(session, task)
        if path.exists():
            path.unlink()
        writer = RecordWriter.create(path, self.records_key(), header, self._max_record)
        self.set_task_state(session, task, "interrupted")
        return writer

    def resume_task_writer(self, session: int, task: str) -> tuple[RecordWriter, RecordContent]:
        return RecordWriter.resume(self.record_path(session, task), self.records_key(),
                                   self._max_record)

    def read_task(self, session: int, task: str) -> RecordContent:
        return read_record(self.record_path(session, task), self.records_key(), self._max_record)

    def list_tasks(self) -> list[tuple[int, str, str]]:
        """Задания участника: (сессия, задание, состояние)."""
        out = []
        for key in sorted(self._p["sessions"]):
            for task, state in sorted(self.session_state(int(key))["tasks"].items()):
                out.append((int(key), task, state))
        return out

    def delete_task(self, session: int, task: str) -> bool:
        """Удаляет запись задания. Возвращает True, если задание уже было отправлено
        экспериментатору (нужен запрос на удаление)."""
        st = self.session_state(session)
        if task not in st["tasks"]:
            raise KeyError("задание не найдено")
        path = self.record_path(session, task)
        if path.exists():
            path.unlink()
        sent = bool(st["packages"])
        st["tasks"][task] = "deleted"
        self._p["deletions"].append(
            {"session": session, "task": task, "at": self._now(), "sent": sent})
        self.save()
        return sent

    # --- удаление всех данных ------------------------------------------
    def wipe(self, keep: frozenset[str] = frozenset()) -> int:
        """Удаляет все файлы программы в каталоге данных; возвращает их число.

        keep — имена пакетов в outbox, которые нужно оставить (запрос на
        удаление, который участник ещё должен отправить).
        """
        removed = 0
        tasks = self.dir / "tasks"
        if tasks.is_dir():
            for sdir in tasks.glob("s[1-4]"):
                for f in list(sdir.glob("*.kcr")) + list(sdir.glob("*.kcr.tmp")):
                    f.unlink()
                    removed += 1
                if not any(sdir.iterdir()):
                    sdir.rmdir()
            if not any(tasks.iterdir()):
                tasks.rmdir()
        if self.outbox.is_dir():
            for f in list(self.outbox.glob("*.kcpkg")) + list(self.outbox.glob("*.tmp")):
                if f.name in keep:
                    continue
                f.unlink()
                removed += 1
            if not any(self.outbox.iterdir()):
                self.outbox.rmdir()
        for f in (self._profile_path, self._key_path,
                  self._profile_path.with_name("profile.kce.tmp"),
                  self._key_path.with_name("key.bin.tmp")):
            if f.exists():
                f.unlink()
                removed += 1
        self._key = None
        self.profile = None
        return removed

    def purge_if_expired(self, retention: _dt.date, today: _dt.date) -> bool:
        """После срока хранения удаляет локальные данные; True, если удалены."""
        if today > retention and (self.exists() or (self.dir / "tasks").exists()
                                  or self.outbox.exists()):
            self.wipe()
            return True
        return False
