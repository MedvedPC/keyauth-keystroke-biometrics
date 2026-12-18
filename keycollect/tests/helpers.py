"""Прохождение заданий и сессий через CollectFlow на синтетических событиях."""
from __future__ import annotations

from keycollect.flow import CollectFlow, TaskSession
from keycollect.runner import Phase, Submit
from synthetic import type_text


def feed(task: TaskSession, text: str, seed: int = 1) -> None:
    """Подаёт события набора строки в источник задания, сдвигая часы."""
    clock = task.flow.platform.clock
    events, end = type_text(text, clock.now_ticks() + 1000, clock.frequency(), seed=seed)
    for ev in events:
        clock.ticks = max(clock.ticks, ev.t_ticks)
        task.source.emit(ev)
        task.tick(text)
    clock.ticks = end


def run_copy(flow: CollectFlow, task: TaskSession, chars: int = 60, seed: int = 1) -> None:
    widget = object()
    task.attach(widget)
    while not task.finished:
        par = task.runner.current_paragraph[:chars]
        feed(task, par, seed)
        res = task.submit_paragraph(par)
        assert res in (Submit.NEXT, Submit.DONE)
        seed += 1


def run_retell(flow: CollectFlow, task: TaskSession, seed: int = 1) -> None:
    clock = flow.platform.clock
    clock.advance(flow.cfg.read_min_s + 0.5)
    task.tick("")
    assert task.hide_passage()
    task.attach(object())
    feed(task, "Луна притягивает воду, и уровень моря меняется.", seed)
    clock.advance(flow.cfg.retell_duration_s)
    task.tick("x")
    assert task.runner.phase is Phase.GRACE
    feed(task, "Конец.", seed + 1)
    task.tick("Луна. Конец.")
    assert task.finished


def run_session(flow: CollectFlow, n: int, seed: int = 1, cfg_min_paragraph: int = 60):
    specs = flow.pending_tasks(n)
    for spec in specs:
        task = flow.start_task(spec)
        if spec.kind == "copy":
            run_copy(flow, task, cfg_min_paragraph, seed)
        else:
            run_retell(flow, task, seed)
    return flow.finish_session(n)
