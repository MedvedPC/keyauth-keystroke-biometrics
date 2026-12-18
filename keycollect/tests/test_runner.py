"""Ход заданий: таймеры, дописывание, пауза, продолжение после сбоя."""
import pytest

from keycollect.config import CollectConfig
from keycollect.events import Mark
from keycollect.platform_.fakes import FakeClock
from keycollect.runner import CopyRunner, Phase, RetellRunner, Submit

PARS = ("а" * 100, "б" * 100, "в" * 100)


@pytest.fixture
def setup():
    cfg = CollectConfig(copy_duration_s=60, copy_grace_s=30, read_min_s=5, read_max_s=10,
                        retell_duration_s=60, retell_grace_s=20, min_paragraph_fraction=0.5)
    clock = FakeClock()
    marks = []
    return cfg, clock, marks


def names(marks):
    return [m.name for m in marks]


def test_copy_paragraphs_and_early_finish(setup):
    cfg, clock, marks = setup
    r = CopyRunner(cfg, clock.frequency(), PARS, marks.append)
    r.start(clock.now_ticks())
    assert r.submit(clock.advance(5), "а" * 10) is Submit.TOO_SHORT
    assert r.submit(clock.advance(5), "а" * 60) is Submit.NEXT
    assert r.paragraph == 1 and r.current_paragraph == PARS[1]
    assert r.submit(clock.advance(5), "б" * 100) is Submit.NEXT
    assert r.submit(clock.advance(5), "в" * 100) is Submit.DONE
    assert r.done
    assert names(marks).count(Mark.TEXT) == 3 and names(marks)[-1] is Mark.TASK_END
    assert r.submit(clock.advance(1), "x" * 100) is Submit.IGNORED


def test_copy_time_up_then_finish_paragraph(setup):
    cfg, clock, marks = setup
    r = CopyRunner(cfg, clock.frequency(), PARS, marks.append)
    r.start(clock.now_ticks())
    assert r.minutes_left(clock.now_ticks()) == 1
    assert not r.tick(clock.advance(59), "")
    assert r.tick(clock.advance(1.1), "")
    assert r.phase is Phase.GRACE and Mark.TIME_UP in names(marks)
    assert r.submit(clock.advance(3), "а" * 80) is Submit.DONE     # дописал абзац — конец
    assert names(marks).count(Mark.PARAGRAPH_START) == 1


def test_copy_grace_timeout(setup):
    cfg, clock, marks = setup
    r = CopyRunner(cfg, clock.frequency(), PARS, marks.append)
    r.start(clock.now_ticks())
    r.tick(clock.advance(61), "")
    assert not r.tick(clock.advance(20), "")
    assert r.tick(clock.advance(11), "частично")
    assert r.done
    text = [m.value for m in marks if m.name is Mark.TEXT][-1]
    assert text == {"par": 0, "text": "частично"}


def test_pause_stops_timer(setup):
    cfg, clock, marks = setup
    r = CopyRunner(cfg, clock.frequency(), PARS, marks.append)
    r.start(clock.now_ticks())
    clock.advance(30)
    r.pause(clock.now_ticks())
    clock.advance(600)                       # окно неактивно 10 минут
    assert not r.tick(clock.now_ticks(), "")
    assert r.submit(clock.now_ticks(), "а" * 100) is Submit.IGNORED
    r.unpause(clock.now_ticks())
    assert abs(r.elapsed_s(clock.advance(10)) - 40) < 1e-6
    assert Mark.FOCUS_LOST in names(marks) and Mark.FOCUS_GAINED in names(marks)


def test_copy_resume(setup):
    cfg, clock, marks = setup
    r = CopyRunner(cfg, clock.frequency(), PARS, marks.append)
    r.start(clock.now_ticks(), {"active_ms": 50_000, "par": 2, "phase": "typing"})
    assert r.paragraph == 2 and Mark.TASK_START not in names(marks)
    assert r.tick(clock.advance(10.5), "")       # осталось 10 с из 60
    assert r.phase is Phase.GRACE


def test_retell_flow(setup):
    cfg, clock, marks = setup
    r = RetellRunner(cfg, clock.frequency(), "Отрывок.", marks.append)
    r.start(clock.now_ticks())
    assert not r.can_hide(clock.advance(2))
    r2 = RetellRunner(cfg, clock.frequency(), "Отрывок.", marks.append)
    r2.start(clock.now_ticks())
    assert r2.read_seconds_left(clock.advance(3)) == 7
    assert r2.can_hide(clock.advance(3))
    assert r2.hide(clock.now_ticks()) and r2.phase is Phase.TYPING
    assert not r2.request_finish()               # до истечения времени нельзя
    r2.on_char(".")                              # точка во время набора ничего не завершает
    assert not r2.tick(clock.advance(30), "текст.")
    assert r2.tick(clock.advance(31), "текст")
    assert r2.phase is Phase.GRACE
    r2.on_char("а")
    assert not r2.tick(clock.advance(1), "текст а")
    r2.on_char(".")
    assert r2.tick(clock.advance(0.1), "текст а.")
    assert r2.done
    assert [m.value for m in marks if m.name is Mark.TEXT][-1]["text"] == "текст а."


def test_retell_early_finish_needs_min_time_and_chars():
    """Досрочное завершение пересказа: только после порога времени и объёма."""
    cfg = CollectConfig(copy_duration_s=60, copy_grace_s=30, read_min_s=5, read_max_s=10,
                        retell_duration_s=480, retell_grace_s=20,
                        retell_min_s=180, retell_min_chars=150)
    clock, marks = FakeClock(), []
    r = RetellRunner(cfg, clock.frequency(), "Отрывок.", marks.append)
    r.start(clock.now_ticks())
    r.tick(clock.advance(cfg.read_min_s + 1), "")
    assert r.hide(clock.now_ticks()) and r.phase is Phase.TYPING
    assert not r.finish_ready(clock.now_ticks(), 500)      # рано по времени
    assert not r.request_finish(clock.now_ticks(), 500)
    r.tick(clock.advance(cfg.retell_min_s), "")
    now = clock.now_ticks()
    assert not r.finish_ready(now, 149)                    # мало символов
    assert r.finish_ready(now, 150)
    assert not r.request_finish()                          # без аргументов нельзя
    assert r.request_finish(now, 150)
    assert Mark.FINISH_REQUESTED in names(marks)           # отметка досрочного завершения
    assert r.tick(clock.now_ticks(), "Текст пересказа.")
    assert r.phase is Phase.DONE


def test_retell_auto_hide_and_grace_timeout(setup):
    cfg, clock, marks = setup
    r = RetellRunner(cfg, clock.frequency(), "Отрывок.", marks.append)
    r.start(clock.now_ticks())
    assert r.tick(clock.advance(10), "")
    assert r.phase is Phase.TYPING and Mark.PASSAGE_HIDDEN in names(marks)
    r.tick(clock.advance(60), "")
    assert r.phase is Phase.GRACE
    assert r.request_finish()
    assert r.tick(clock.advance(0.1), "итог")
    r3 = RetellRunner(cfg, clock.frequency(), "Отрывок.", marks.append)
    r3.start(clock.now_ticks(), {"active_ms": 59_000, "par": 0, "phase": "typing"})
    r3.tick(clock.advance(2), "")
    assert r3.phase is Phase.GRACE
    assert r3.tick(clock.advance(21), "")
    assert r3.done


def test_retell_resume_during_reading_shows_passage_again(setup):
    cfg, clock, marks = setup
    r = RetellRunner(cfg, clock.frequency(), "Отрывок.", marks.append)
    r.start(clock.now_ticks(), {"active_ms": 4_000, "par": 0, "phase": "reading"})
    assert r.phase is Phase.READING and names(marks) == [Mark.PASSAGE_SHOWN]
    assert not r.can_hide(clock.advance(1))
