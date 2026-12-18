"""Ход задания: переписывание и пересказ (логика без интерфейса и ОС).

Время задания — «активное»: при потере фокуса окна таймер останавливается
(pause/unpause). Отметки задания (начало/конец абзаца, истечение времени,
скрытие отрывка и т.п.) передаются в запись через emit.

Переписывание (CopyRunner): абзацы по очереди, переход по Enter; абзац
принимается, если набрано не меньше min_paragraph_fraction его длины. По
истечении copy_duration_s участник дописывает текущий абзац; не дольше
copy_grace_s, затем задание завершается автоматически.

Пересказ (RetellRunner): отрывок показывается не меньше read_min_s и не
больше read_max_s, затем скрывается без возможности вернуться; пересказ
длится retell_duration_s, затем участник дописывает текущее предложение
(конец — «.», «!», «?» или кнопка «Завершить»), не дольше retell_grace_s.
"""
from __future__ import annotations

import math
from enum import Enum
from typing import Callable

from .config import CollectConfig
from .events import Mark, Marker

SENTENCE_END = frozenset(".!?")


class Phase(str, Enum):
    READING = "reading"
    TYPING = "typing"
    GRACE = "grace"
    DONE = "done"


class Submit(str, Enum):
    NEXT = "next"            # абзац принят, показан следующий
    DONE = "done"            # абзац принят, задание завершено
    TOO_SHORT = "too_short"  # набрано слишком мало — абзац не принят
    IGNORED = "ignored"      # переход по Enter в этой фазе не действует


Emit = Callable[[Marker], None]


class _Timer:
    """Накопитель активного времени в тиках с паузами."""

    def __init__(self, freq: int) -> None:
        self.freq = freq
        self.acc = 0
        self.since: int | None = None

    def run(self, now: int) -> None:
        if self.since is None:
            self.since = now

    def stop(self, now: int) -> None:
        if self.since is not None:
            self.acc += max(0, now - self.since)
            self.since = None

    def seconds(self, now: int) -> float:
        extra = max(0, now - self.since) if self.since is not None else 0
        return (self.acc + extra) / self.freq

    def reset(self, now: int, seconds: float = 0.0) -> None:
        self.acc = int(round(seconds * self.freq))
        self.since = now if self.since is not None else None

    @property
    def running(self) -> bool:
        return self.since is not None


class TaskRunner:
    """Общая часть: фаза, таймер, пауза, отметки."""

    def __init__(self, cfg: CollectConfig, freq: int, emit: Emit) -> None:
        self.cfg = cfg
        self.phase = Phase.TYPING
        self.paragraph = 0
        self._timer = _Timer(freq)
        self._emit_cb = emit
        self.paused = False

    def _emit(self, name: Mark, now: int, value: object = None) -> None:
        self._emit_cb(Marker(name, now, value))

    def pause(self, now: int) -> None:
        """Окно потеряло фокус: таймер стоит."""
        if not self.paused and self.phase is not Phase.DONE:
            self.paused = True
            self._timer.stop(now)
            self._emit(Mark.FOCUS_LOST, now)

    def unpause(self, now: int) -> None:
        if self.paused and self.phase is not Phase.DONE:
            self.paused = False
            self._timer.run(now)
            self._emit(Mark.FOCUS_GAINED, now)

    def elapsed_s(self, now: int) -> float:
        """Активное время текущей части задания (чтение или набор), секунды."""
        return self._timer.seconds(now)

    def progress(self, now: int) -> dict:
        """Состояние для отметки PROGRESS (используется при продолжении)."""
        return {"active_ms": int(self.elapsed_s(now) * 1000), "par": self.paragraph,
                "phase": self.phase.value}

    @property
    def done(self) -> bool:
        return self.phase is Phase.DONE

    def _clip(self, text: str) -> str:
        return text[: self.cfg.max_paragraph_chars]

    def _finish(self, now: int, text: str) -> None:
        self._emit(Mark.TEXT, now, {"par": self.paragraph, "text": self._clip(text)})
        self._emit(Mark.PARAGRAPH_END, now, self.paragraph)
        self._emit(Mark.TASK_END, now)
        self._timer.stop(now)
        self.phase = Phase.DONE

    def _minutes_left(self, now: int, duration: float) -> int:
        return max(0, math.ceil((duration - self.elapsed_s(now)) / 60))


class CopyRunner(TaskRunner):
    """Переписывание текста по абзацам."""

    def __init__(self, cfg: CollectConfig, freq: int, paragraphs: tuple[str, ...],
                 emit: Emit) -> None:
        super().__init__(cfg, freq, emit)
        if not paragraphs:
            raise ValueError("нет абзацев")
        self.paragraphs = paragraphs

    def start(self, now: int, resume: dict | None = None) -> None:
        """Начинает задание или продолжает его после сбоя (resume — отметка PROGRESS)."""
        if resume is None:
            self._emit(Mark.TASK_START, now)
            self._emit(Mark.PARAGRAPH_START, now, 0)
            self.phase = Phase.TYPING
        else:
            self.paragraph = min(int(resume["par"]), len(self.paragraphs) - 1)
            self._timer.reset(now, resume["active_ms"] / 1000)
            self.phase = Phase.GRACE if resume["phase"] == Phase.GRACE.value else Phase.TYPING
            self._emit(Mark.PARAGRAPH_START, now, self.paragraph)
        self._timer.run(now)

    @property
    def current_paragraph(self) -> str:
        return self.paragraphs[self.paragraph]

    def minutes_left(self, now: int) -> int:
        return self._minutes_left(now, self.cfg.copy_duration_s)

    def tick(self, now: int, current_text: str) -> bool:
        """Проверка таймеров; True, если фаза изменилась."""
        if self.paused or self.phase is Phase.DONE:
            return False
        t = self.elapsed_s(now)
        if self.phase is Phase.TYPING and t >= self.cfg.copy_duration_s:
            self.phase = Phase.GRACE
            self._emit(Mark.TIME_UP, now)
            return True
        if self.phase is Phase.GRACE and t >= self.cfg.copy_duration_s + self.cfg.copy_grace_s:
            self._finish(now, current_text)
            return True
        return False

    def submit(self, now: int, text: str) -> Submit:
        """Участник нажал Enter в конце абзаца."""
        if self.phase not in (Phase.TYPING, Phase.GRACE) or self.paused:
            return Submit.IGNORED
        need = self.cfg.min_paragraph_fraction * len(self.current_paragraph)
        if len(text.strip()) < need:
            return Submit.TOO_SHORT
        if self.phase is Phase.GRACE or self.paragraph == len(self.paragraphs) - 1:
            self._finish(now, text)
            return Submit.DONE
        self._emit(Mark.TEXT, now, {"par": self.paragraph, "text": self._clip(text)})
        self._emit(Mark.PARAGRAPH_END, now, self.paragraph)
        self.paragraph += 1
        self._emit(Mark.PARAGRAPH_START, now, self.paragraph)
        return Submit.NEXT


class RetellRunner(TaskRunner):
    """Пересказ: чтение отрывка, затем набор по памяти."""

    def __init__(self, cfg: CollectConfig, freq: int, passage: str, emit: Emit) -> None:
        super().__init__(cfg, freq, emit)
        self.passage = passage
        self.phase = Phase.READING
        self._finish_pending = False

    def start(self, now: int, resume: dict | None = None) -> None:
        """Начинает чтение отрывка или продолжает пересказ после сбоя.

        При сбое во время чтения отрывок показывается заново; при сбое во
        время набора отрывок не показывается, набор продолжается с остатком
        времени.
        """
        if resume is None or resume["phase"] == Phase.READING.value:
            if resume is None:
                self._emit(Mark.TASK_START, now)
            self._emit(Mark.PASSAGE_SHOWN, now)
            self.phase = Phase.READING
            self._timer.reset(now, 0.0)
        else:
            self._timer.reset(now, resume["active_ms"] / 1000)
            self.phase = Phase.GRACE if resume["phase"] == Phase.GRACE.value else Phase.TYPING
            self._emit(Mark.PARAGRAPH_START, now, 0)
        self._timer.run(now)

    def can_hide(self, now: int) -> bool:
        return self.phase is Phase.READING and self.elapsed_s(now) >= self.cfg.read_min_s

    def read_seconds_left(self, now: int) -> int:
        return max(0, math.ceil(self.cfg.read_max_s - self.elapsed_s(now)))

    def hide(self, now: int) -> bool:
        """Скрывает отрывок и начинает набор пересказа (кнопка или по времени)."""
        if self.phase is not Phase.READING:
            return False
        self._emit(Mark.PASSAGE_HIDDEN, now)
        self._emit(Mark.PARAGRAPH_START, now, 0)
        self.phase = Phase.TYPING
        self._timer.reset(now, 0.0)
        return True

    def minutes_left(self, now: int) -> int:
        if self.phase is Phase.READING:
            return math.ceil(self.cfg.retell_duration_s / 60)
        return self._minutes_left(now, self.cfg.retell_duration_s)

    def on_char(self, ch: str) -> None:
        """Символ набран: после истечения времени конец предложения завершает задание."""
        if self.phase is Phase.GRACE and ch in SENTENCE_END:
            self._finish_pending = True

    def finish_ready(self, now: int, chars: int) -> bool:
        """Доступна ли кнопка «Завершить».

        После истечения времени — всегда; во время набора — когда прошло
        ``retell_min_s`` и набрано не меньше ``retell_min_chars`` символов
        (иначе пересказы вырождаются в одну-две фразы).
        """
        if self.phase is Phase.GRACE:
            return True
        if self.phase is not Phase.TYPING:
            return False
        return self.elapsed_s(now) >= self.cfg.retell_min_s \
            and chars >= self.cfg.retell_min_chars

    def request_finish(self, now: int | None = None, chars: int = 0) -> bool:
        """Кнопка «Завершить»: после истечения времени или досрочно.

        Досрочное завершение проверяется по ``finish_ready``; отметка
        ``FINISH_REQUESTED`` в записи отличает его от завершения по таймеру.
        """
        if self.phase is Phase.GRACE:
            self._finish_pending = True
            return True
        if now is None or not self.finish_ready(now, chars):
            return False
        self._emit(Mark.FINISH_REQUESTED, now)
        self.phase = Phase.GRACE
        self._finish_pending = True
        return True

    def tick(self, now: int, current_text: str) -> bool:
        """Проверка таймеров и отложенного завершения; True, если фаза изменилась."""
        if self.phase is Phase.DONE:
            return False
        if self._finish_pending and self.phase is Phase.GRACE:
            self._finish(now, current_text)
            return True
        if self.paused:
            return False
        t = self.elapsed_s(now)
        if self.phase is Phase.READING and t >= self.cfg.read_max_s:
            return self.hide(now)
        if self.phase is Phase.TYPING and t >= self.cfg.retell_duration_s:
            self.phase = Phase.GRACE
            self._emit(Mark.TIME_UP, now)
            return True
        if self.phase is Phase.GRACE and t >= self.cfg.retell_duration_s + self.cfg.retell_grace_s:
            self._finish(now, current_text)
            return True
        return False
