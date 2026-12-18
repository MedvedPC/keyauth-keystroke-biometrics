"""Ход сбора у участника: профиль, сессии, задания, пакеты, удаление.

Модуль не зависит от tkinter: интерфейс (keycollect.ui) вызывает методы
CollectFlow и TaskSession, а события клавиатуры приходят от KeySource
платформы. Поэтому весь ход сбора проверяется тестами на фейках.
"""
from __future__ import annotations

import datetime as _dt
from dataclasses import dataclass
from typing import Callable

from . import __version__
from .codes import parse_code
from .config import CollectConfig
from .consent import consent_record
from .crypto import IntegrityError
from .events import CharEvent, Mark, Marker, RawKeyEvent
from .localstore import LocalStore, now_iso
from .package import build_deletion_request, build_session_package
from .plan import SessionStatus, TaskSpec, next_session, session_status, session_tasks
from .platform_.interface import KeySource
from .platform_.select import Platform
from .recorder import Recorder
from .runner import CopyRunner, Phase, RetellRunner, Submit
from .texts import TextSet


def _local_now() -> _dt.datetime:
    """Текущее местное время с часовым поясом."""
    return _dt.datetime.now().astimezone()


@dataclass
class SessionInfo:
    number: int
    status: SessionStatus
    available_at: _dt.datetime | None


class TaskSession:
    """Одно выполняемое задание: запись, таймеры, источник событий клавиатуры."""

    def __init__(self, flow: "CollectFlow", spec: TaskSpec, recorder: Recorder,
                 runner: CopyRunner | RetellRunner, source: KeySource) -> None:
        self.flow = flow
        self.spec = spec
        self.recorder = recorder
        self.runner = runner
        self.source = source
        self._clock = flow.platform.clock
        self._last_flush = self._clock.now_ticks()
        self.finished = False

    # --- события окна --------------------------------------------------
    def attach(self, widget: object) -> None:
        """Подключает захват клавиатуры к полю ввода задания."""
        self.source.attach(widget, self.on_key, self.on_layout)

    def on_key(self, ev: RawKeyEvent | CharEvent) -> None:
        if self.finished or self.runner.paused:
            return
        if self.runner.phase not in (Phase.TYPING, Phase.GRACE):
            return
        self.recorder.add_key(ev)
        if isinstance(ev, CharEvent) and isinstance(self.runner, RetellRunner):
            self.runner.on_char(chr(ev.codepoint))

    def on_layout(self, lang: int) -> None:
        if not self.finished:
            self.recorder.add_marker(Marker(Mark.LAYOUT, self._clock.now_ticks(), lang))

    def focus_changed(self, has_focus: bool) -> None:
        """Окно получило или потеряло фокус (пауза таймера)."""
        if self.finished or not self.flow.cfg.pause_on_focus_loss:
            return
        now = self._clock.now_ticks()
        if has_focus:
            self.runner.unpause(now)
        else:
            self.runner.pause(now)

    # --- управление заданием ---------------------------------------------
    def tick(self, current_text: str) -> bool:
        """Периодический вызов из интерфейса; True, если состояние изменилось."""
        if self.finished:
            return False
        now = self._clock.now_ticks()
        changed = self.runner.tick(now, current_text)
        if self.runner.done:
            self._finalize()
            return True
        if (now - self._last_flush) / self._clock.frequency() >= self.flow.cfg.flush_interval_s:
            self.checkpoint()
        return changed

    def checkpoint(self) -> None:
        """Отметка прогресса и сброс блока на диск."""
        now = self._clock.now_ticks()
        self.recorder.add_marker(Marker(Mark.PROGRESS, now, self.runner.progress(now)))
        self.recorder.flush()
        self._last_flush = now

    def submit_paragraph(self, text: str) -> Submit:
        """Enter в переписывании."""
        if not isinstance(self.runner, CopyRunner):
            return Submit.IGNORED
        res = self.runner.submit(self._clock.now_ticks(), text)
        if self.runner.done:
            self._finalize()
        elif res is Submit.NEXT:
            self.checkpoint()
        return res

    def hide_passage(self) -> bool:
        """Кнопка «Начать пересказ»."""
        if isinstance(self.runner, RetellRunner) and self.runner.can_hide(self._clock.now_ticks()):
            return self.runner.hide(self._clock.now_ticks())
        return False

    def request_finish(self, current_text: str = "") -> bool:
        """Кнопка «Завершить»: после истечения времени или досрочно."""
        if not isinstance(self.runner, RetellRunner):
            return False
        now = self._clock.now_ticks()
        return self.runner.request_finish(now, len(current_text.strip()))

    def suspend(self) -> None:
        """Закрытие программы посреди задания: всё накопленное — на диск."""
        if not self.finished:
            self.checkpoint()
            self.source.detach()

    def _finalize(self) -> None:
        self.recorder.flush(final=True)
        self.source.detach()
        self.finished = True
        self.flow.store.set_task_state(self.spec.session, self.spec.task, "complete")


class CollectFlow:
    """Ход сбора данных у участника."""

    def __init__(self, cfg: CollectConfig, texts: TextSet, platform: Platform,
                 consent_sha256: str, now: Callable[[], _dt.datetime] | None = None) -> None:
        self.cfg = cfg
        self.texts = texts
        self.platform = platform
        self.consent_sha256 = consent_sha256
        self._now = now or _local_now
        self.store = LocalStore(platform.data_dir, platform.protector, cfg.max_record_bytes,
                                clock_now=self._now_iso)

    def _now_iso(self) -> str:
        return self._now().replace(microsecond=0).isoformat()

    # --- запуск и регистрация ---------------------------------------------
    def startup(self) -> str:
        """'expired' — срок хранения истёк, данные удалены; 'existing'; 'new'."""
        if self.store.purge_if_expired(self.cfg.retention_date(), self._now().date()):
            return "expired"
        if self.store.exists():
            self.store.load()
            return "existing"
        return "new"

    def expired(self) -> bool:
        return self._now().date() > self.cfg.retention_date()

    def register(self, code_text: str, consent_accepted: bool, keyboard: str) -> str:
        """Создаёт профиль участника по коду из бланка согласия.

        Raises:
            ValueError: неверный код, нет согласия или неверный тип клавиатуры.
        """
        if not consent_accepted:
            raise ValueError("без согласия участие невозможно")
        if self.expired():
            raise ValueError("срок проведения исследования истёк")
        participant = parse_code(code_text)
        rec = consent_record(self.cfg.consent_version, self.consent_sha256, self._now_iso())
        self.store.create(participant, rec, keyboard, self.texts.sha256)
        return participant

    # --- сессии ---------------------------------------------------------
    def overview(self) -> list[SessionInfo]:
        sessions = self.store.profile["sessions"] if self.store.profile else {}
        return [SessionInfo(n, *session_status(sessions, n, self.cfg, self._now()))
                for n in range(1, self.cfg.sessions_total + 1)]

    def current_session(self) -> tuple[int | None, SessionStatus | None, _dt.datetime | None]:
        return next_session(self.store.profile["sessions"], self.cfg, self._now())

    def needs_warmup(self, n: int) -> bool:
        return (self.cfg.warmup_enabled and n == 1
                and not self.store.profile["warmup_done"])

    def mark_warmup_done(self) -> None:
        self.store.profile["warmup_done"] = True
        self.store.save()

    def layout_ok(self) -> bool:
        """Включена ли русская раскладка (неизвестная раскладка не блокирует)."""
        lang = self.platform.layout.current_lang_id()
        return lang is None or lang == self.cfg.required_layout_lang

    def pending_tasks(self, n: int) -> list[TaskSpec]:
        """Невыполненные задания сессии в порядке выполнения."""
        return [t for t in session_tasks(self.texts, n)
                if self.store.task_state(n, t.task) not in ("complete", "deleted")]

    def can_resume(self, spec: TaskSpec) -> bool:
        """Есть ли прерванная запись задания, которую можно продолжить."""
        if self.store.task_state(spec.session, spec.task) != "interrupted":
            return False
        path = self.store.record_path(spec.session, spec.task)
        return path.exists()

    def start_task(self, spec: TaskSpec, resume: bool = False) -> TaskSession:
        """Начинает задание (или продолжает прерванное).

        Raises:
            IntegrityError: если прерванная запись повреждена (тогда только заново).
        """
        if self.expired():
            raise ValueError("срок проведения исследования истёк")
        st = self.store.session_state(spec.session)
        if st["started"] is None:
            st["started"] = self._now_iso()
            self.store.save()
        clock = self.platform.clock
        freq = clock.frequency()
        source = self.platform.make_key_source()
        progress = None
        if resume and self.can_resume(spec):
            writer, content = self.store.resume_task_writer(spec.session, spec.task)
            seg = content.last_segment + 1
            n_keys = sum(1 for _, _, it in content.items() if not isinstance(it, Marker))
            recorder = Recorder(writer, self.cfg, freq, segment=seg, events_so_far=n_keys)
            for _, _, it in content.items():
                if isinstance(it, Marker) and it.name is Mark.PROGRESS:
                    progress = it.value
            if progress is None:
                progress = {"active_ms": 0, "par": 0,
                            "phase": "typing" if spec.kind == "copy" else "reading"}
            recorder.add_marker(Marker(Mark.RESUME, clock.now_ticks(), seg))
        else:
            header = {
                "format": "keycollect-record", "schema_version": 1,
                "participant": self.store.participant, "session": spec.session,
                "task": spec.task, "kind": spec.kind, "role": spec.role,
                "created": self._now_iso(), "capture_method": source.method,
                "platform": self.platform.name, "texts_sha256": self.texts.sha256,
                "app_version": __version__,
            }
            writer = self.store.new_task_writer(spec.session, spec.task, header)
            recorder = Recorder(writer, self.cfg, freq)
        lang = self.platform.layout.current_lang_id()
        if lang is not None:
            recorder.add_marker(Marker(Mark.LAYOUT, clock.now_ticks(), lang))
        emit = recorder.add_marker
        if spec.kind == "copy":
            runner: CopyRunner | RetellRunner = CopyRunner(
                self.cfg, freq, self.texts.copy[spec.session].paragraphs, emit)
        else:
            runner = RetellRunner(self.cfg, freq, self.texts.retell[spec.session].text, emit)
        runner.start(clock.now_ticks(), progress)
        task = TaskSession(self, spec, recorder, runner, source)
        task.checkpoint()
        return task

    def session_complete(self, n: int) -> bool:
        return not self.pending_tasks(n)

    def finish_session(self, n: int):
        """Отмечает сессию завершённой и готовит пакет для экспериментатора."""
        st = self.store.session_state(n)
        if not self.session_complete(n):
            raise ValueError("в сессии есть невыполненные задания")
        if st["completed"] is None:
            st["completed"] = self._now_iso()
            self.store.save()
        return build_session_package(self.store, n, self.cfg.public_key_bytes(),
                                     self._now_iso(), self.cfg.max_package_bytes)

    # --- просмотр и удаление -------------------------------------------
    def typed_text(self, session: int, task: str) -> list[str]:
        """Набранный участником текст задания (по абзацам) для просмотра."""
        content = self.store.read_task(session, task)
        out: dict[int, str] = {}
        for _, _, it in content.items():
            if isinstance(it, Marker) and it.name is Mark.TEXT:
                out[it.value["par"]] = it.value["text"]
        return [out[k] for k in sorted(out)]

    def delete_task(self, session: int, task: str):
        """Удаляет задание; если оно уже отправлено — готовит запрос на удаление."""
        sent = self.store.delete_task(session, task)
        if not sent:
            return None
        items = [{"session": session, "task": task, "at": self._now_iso()}]
        return build_deletion_request(self.store, items, self.cfg.public_key_bytes(),
                                      self._now_iso(), self.cfg.max_package_bytes)

    def withdraw(self):
        """Отзыв согласия: удаляет все локальные данные; если что-то уже
        отправлено — оставляет запрос на удаление всех данных у экспериментатора."""
        sent = any(s["packages"] for s in self.store.profile["sessions"].values())
        req = None
        if sent:
            req = build_deletion_request(
                self.store, [{"session": 0, "task": "*", "at": self._now_iso()}],
                self.cfg.public_key_bytes(), self._now_iso(), self.cfg.max_package_bytes)
        self.store.wipe(keep=frozenset({req.name}) if req else frozenset())
        return req


__all__ = ["CollectFlow", "TaskSession", "SessionInfo", "IntegrityError", "now_iso"]
