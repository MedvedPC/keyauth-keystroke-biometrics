"""Хранилище экспериментатора: реестр участников, импорт пакетов, удаление.

Каталог lab_dir:
    keyring.json              — ключи (keys.py)
    registry.kce              — реестр участников (AES-256-GCM, подключ registry)
    data/P07/s1/C1.kce        — задания (AES-256-GCM, подключ data, AD = участник,
                                сессия, задание)
    actions.jsonl             — журнал действий без содержимого (время, действие,
                                код участника, сессия, задание, исход)

Импорт пакета: проверка подписи-AEAD и структуры (package.open_package),
срок хранения, участник выдан и не отозвал согласие, бумажное согласие
получено, токен участника совпадает с первым принятым (TOFU), пакет не
импортировался ранее, задания соответствуют сессии. Запрос на удаление
принимается только с тем же токеном.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from ..codes import is_participant_id, make_code, participant_id
from ..crypto import IntegrityError, aead_decrypt, aead_encrypt
from ..localstore import atomic_write
from ..package import open_package, task_digest
from .config import LabConfig
from .keys import LabKeys

REGISTRY_VERSION = 1
_REG_AD = b"keycollect/lab/registry/v1\x00"
MAX_REGISTRY_BYTES = 4 * 1024 * 1024


class ImportRefused(Exception):
    """Пакет отклонён по правилам импорта (причина — в тексте, без содержимого)."""


def _now() -> str:
    return _dt.datetime.now().astimezone().replace(microsecond=0).isoformat()


@dataclass
class ImportResult:
    kind: str
    participant: str
    session: int | None = None
    imported: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)


class LabStore:
    """Реестр и шифрованные данные экспериментатора."""

    def __init__(self, lab_dir: str | Path, keys: LabKeys, cfg: LabConfig) -> None:
        self.dir = Path(lab_dir)
        self.keys = keys
        self.cfg = cfg
        self._reg_key = keys.subkey("registry")
        self._data_key = keys.subkey("data")
        self.registry = self._load_registry()

    # --- реестр и журнал -------------------------------------------------
    @property
    def _reg_path(self) -> Path:
        return self.dir / "registry.kce"

    def _load_registry(self) -> dict:
        if not self._reg_path.exists():
            return {"version": REGISTRY_VERSION, "next_number": 1, "participants": {},
                    "packages": []}
        if self._reg_path.stat().st_size > MAX_REGISTRY_BYTES:
            raise IntegrityError("реестр: файл слишком большой")
        plain = aead_decrypt(self._reg_key, self._reg_path.read_bytes(), _REG_AD)
        reg = json.loads(plain.decode("utf-8"))
        if not isinstance(reg, dict) or reg.get("version") != REGISTRY_VERSION:
            raise IntegrityError("реестр: неподдерживаемый формат")
        return reg

    def _save_registry(self) -> None:
        blob = aead_encrypt(self._reg_key, json.dumps(self.registry, ensure_ascii=False)
                            .encode("utf-8"), _REG_AD)
        atomic_write(self._reg_path, blob)

    def log_action(self, action: str, participant: str = "", session: int | None = None,
                   task: str = "", result: str = "ok") -> None:
        """Запись в журнал действий: только идентификаторы и исход, без содержимого."""
        line = json.dumps({"at": _now(), "action": action, "participant": participant,
                           "session": session, "task": task, "result": result},
                          ensure_ascii=False)
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.dir / "actions.jsonl", "a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def _participant(self, pid: str) -> dict:
        p = self.registry["participants"].get(pid)
        if p is None:
            raise ImportRefused("участник не выдавался")
        return p

    # --- участники ------------------------------------------------------
    def new_participant(self) -> str:
        """Выдаёт следующий код участника (P01-8, P02-6, ...)."""
        number = self.registry["next_number"]
        code = make_code(number)
        pid = code.split("-")[0]
        self.registry["participants"][pid] = {
            "issued": _now(), "consent_paper": None, "profile_hash": None,
            "keyboard": None, "consent": None, "tasks": {}, "withdrawn": None,
            "app_versions": {}}
        self.registry["next_number"] = number + 1
        self._save_registry()
        self.log_action("new_participant", pid)
        return code

    def mark_consent(self, pid: str) -> str:
        """Отмечает получение подписанного бумажного бланка согласия.

        Принимает и полный код участника (``P07-3``), и идентификатор
        (``P07``); у кода проверяется контрольная цифра.

        Returns:
            Идентификатор участника.

        Raises:
            ImportRefused: участник не выдавался.
            ValueError: неверный формат или контрольная цифра кода.
        """
        pid = participant_id(pid)
        p = self._participant(pid)
        p["consent_paper"] = _now()
        self._save_registry()
        self.log_action("consent_received", pid)
        return pid

    # --- данные заданий ----------------------------------------------------
    def _task_path(self, pid: str, session: int, task: str) -> Path:
        if not is_participant_id(pid) or session not in (1, 2, 3, 4) \
                or not task.isalnum() or len(task) > 3:
            raise ValueError("неверная ссылка на задание")
        return self.dir / "data" / pid / f"s{session}" / f"{task}.kce"

    @staticmethod
    def _task_ad(pid: str, session: int, task: str) -> bytes:
        return f"keycollect/lab/task/v1\x00{pid}|{session}|{task}".encode("utf-8")

    def _write_task(self, pid: str, session: int, entry: dict) -> None:
        task = entry["task"]
        blob = aead_encrypt(self._data_key, json.dumps(entry, ensure_ascii=False)
                            .encode("utf-8"), self._task_ad(pid, session, task))
        atomic_write(self._task_path(pid, session, task), blob)

    def read_task(self, pid: str, session: int, task: str) -> dict:
        """Расшифровывает задание и сверяет его контрольную сумму с реестром."""
        path = self._task_path(pid, session, task)
        if path.stat().st_size > self.cfg.max_package_bytes * 8:
            raise IntegrityError("задание: файл слишком большой")
        plain = aead_decrypt(self._data_key, path.read_bytes(), self._task_ad(pid, session, task))
        entry = json.loads(plain.decode("utf-8"))
        meta = self._participant(pid)["tasks"].get(f"{session}/{task}")
        if meta is None or task_digest(entry["chunks"]) != meta["sha256"]:
            raise IntegrityError("задание: не совпадает с реестром")
        return entry

    def iter_tasks(self) -> Iterator[tuple[str, dict, dict]]:
        """(участник, сведения об участнике, задание) по всем импортированным заданиям."""
        for pid in sorted(self.registry["participants"]):
            p = self.registry["participants"][pid]
            for key in sorted(p["tasks"]):
                s, t = key.split("/")
                yield pid, p, self.read_task(pid, int(s), t)

    def _delete_task(self, pid: str, session: int, task: str) -> bool:
        p = self._participant(pid)
        path = self._task_path(pid, session, task)
        existed = p["tasks"].pop(f"{session}/{task}", None) is not None
        if path.exists():
            path.unlink()
            existed = True
        return existed

    def delete_participant(self, pid: str, reason: str = "experimenter") -> int:
        """Удаляет все данные участника; код остаётся в реестре с отметкой отзыва."""
        p = self._participant(pid)
        n = 0
        for key in list(p["tasks"]):
            s, t = key.split("/")
            n += int(self._delete_task(pid, int(s), t))
        pdir = self.dir / "data" / pid
        if pdir.is_dir():
            shutil.rmtree(pdir)
        p["withdrawn"] = _now()
        p["keyboard"] = None
        self._save_registry()
        self.log_action("delete_participant", pid, result=reason)
        return n

    # --- импорт -----------------------------------------------------------
    def import_package(self, path: str | Path, today: _dt.date | None = None) -> ImportResult:
        """Импортирует пакет сессии или запрос на удаление.

        Raises:
            IntegrityError: пакет повреждён или подменён.
            ImportRefused: пакет нарушает правила импорта.
        """
        today = today or _dt.date.today()
        if today > self.cfg.retention_date():
            raise ImportRefused("срок хранения данных истёк")
        header, body = open_package(path, self.keys.private_key, self.cfg.max_package_bytes)
        if header["recipient"] != self.keys.key_id:
            raise ImportRefused("пакет зашифрован не на этот ключ")
        pid = header["participant"]
        p = self._participant(pid)
        profile_hash_new = hashlib.sha256(base64.b64decode(body["token"])).hexdigest()
        if p["profile_hash"] is not None and p["profile_hash"] != profile_hash_new:
            self.log_action("import", pid, result="token_mismatch")
            raise ImportRefused("токен участника не совпадает с ранее принятым")
        if header["package_id"] in self.registry["packages"]:
            self.log_action("import", pid, result="duplicate")
            return ImportResult(header["kind"], pid, skipped=["пакет уже импортирован"])

        if header["kind"] == "deletion":
            if p["profile_hash"] is None:
                raise ImportRefused("от участника ещё не было пакетов")
            res = ImportResult("deletion", pid)
            for it in body["items"]:
                if it["session"] == 0 and it["task"] == "*":
                    self.registry["packages"].append(header["package_id"])
                    self.delete_participant(pid, reason="participant_request")
                    res.deleted.append("*")
                    return res
                if self._delete_task(pid, it["session"], it["task"]):
                    res.deleted.append(f"{it['session']}/{it['task']}")
                    self.log_action("delete_task", pid, it["session"], it["task"],
                                    "participant_request")
            self.registry["packages"].append(header["package_id"])
            self._save_registry()
            return res

        if p["withdrawn"]:
            raise ImportRefused("участник отозвал согласие")
        if self.cfg.require_paper_consent and not p["consent_paper"]:
            raise ImportRefused("не отмечено получение подписанного бланка согласия")
        session = body["session"]
        res = ImportResult("session", pid, session)
        expected = {f"C{session}", f"R{session}"}
        for entry in body["tasks"]:
            task = entry["task"]
            if task not in expected:
                raise ImportRefused("задание не соответствует сессии")
            key = f"{session}/{task}"
            old = p["tasks"].get(key)
            if old is not None and old["complete"] and not entry["complete"]:
                res.skipped.append(key)
                continue
            self._write_task(pid, session, entry)
            p["tasks"][key] = {"imported": _now(), "complete": entry["complete"],
                               "sha256": entry["sha256"], "package": header["package_id"]}
            res.imported.append(key)
            self.log_action("import_task", pid, session, task,
                            "complete" if entry["complete"] else "interrupted")
        p["profile_hash"] = profile_hash_new
        p["keyboard"] = body["keyboard"]
        p["consent"] = body["consent"]
        # версия программы участника по сессии: сбор мог идти на разных версиях
        p.setdefault("app_versions", {})[str(session)] = str(header.get("app_version", ""))
        self.registry["packages"].append(header["package_id"])
        self._save_registry()
        return res

    # --- проверка и очистка ---------------------------------------------
    def verify(self) -> list[str]:
        """Проверяет все задания (AEAD и контрольные суммы); список проблем."""
        problems = []
        for pid, p in self.registry["participants"].items():
            for key in p["tasks"]:
                s, t = key.split("/")
                try:
                    self.read_task(pid, int(s), t)
                except (IntegrityError, OSError, ValueError, KeyError):
                    problems.append(f"{pid} {key}")
        return problems

    def purge(self, today: _dt.date | None = None, force: bool = False) -> None:
        """Удаляет все данные исследования после срока хранения (или принудительно)."""
        today = today or _dt.date.today()
        if not force and today <= self.cfg.retention_date():
            raise ImportRefused("срок хранения ещё не истёк (используйте --force)")
        for sub in ("data", "exports"):
            d = self.dir / sub
            if d.is_dir():
                shutil.rmtree(d)
        if self._reg_path.exists():
            self._reg_path.unlink()
        self.registry = self._load_registry()
        self.log_action("purge", result="forced" if force else "retention")
