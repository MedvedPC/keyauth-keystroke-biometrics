"""Ход сбора у участника на фейках: регистрация, сессии, сбой, удаление, срок хранения."""
import datetime as dt

import pytest

from keycollect.crypto import IntegrityError
from keycollect.events import CharEvent, Mark, Marker, RawKeyEvent
from keycollect.plan import SessionStatus
from keycollect.runner import Phase, Submit
from helpers import feed, run_copy, run_retell, run_session


def register(flow, number=7):
    from keycollect.codes import make_code
    assert flow.startup() == "new"
    return flow.register(make_code(number), True, "laptop")


def test_register_requires_consent_and_valid_code(flow):
    assert flow.startup() == "new"
    with pytest.raises(ValueError):
        flow.register("P07-0", False, "laptop")
    with pytest.raises(ValueError):
        flow.register("P07-0", True, "laptop")      # неверная контрольная цифра
    pid = register(flow)
    assert pid == "P07"
    p = flow.store.profile
    assert p["consent"]["sha256"] == flow.consent_sha256 and p["keyboard"] == "laptop"
    assert "Максимов" not in str(p)                  # ФИО в профиле нет


def test_full_session_records_and_package(flow, fake_platform):
    register(flow)
    assert flow.needs_warmup(1)
    flow.mark_warmup_done()
    assert not flow.needs_warmup(1)
    path = run_session(flow, 1)
    assert path.exists() and path.suffix == ".kcpkg"
    st = flow.store.session_state(1)
    assert st["completed"] and st["tasks"] == {"C1": "complete", "R1": "complete"}
    c = flow.store.read_task(1, "C1")
    assert c.complete and c.header["capture_method"] == "fake"
    keys = [it for _, _, it in c.items() if isinstance(it, RawKeyEvent)]
    assert len(keys) > 100 and any(k.scan == 0x2A for k in keys)   # Shift записан со скан-кодом
    texts = flow.typed_text(1, "C1")
    assert len(texts) == 4 and texts[0].startswith("Облака")
    # источник отключён после задания
    assert not any(s.attached for s in fake_platform.sources)


def test_task_session_early_finish_uses_text_length(flow):
    """Кнопка в интерфейсе передаёт текст: длина считается по нему."""
    register(flow)
    flow.mark_warmup_done()
    specs = flow.pending_tasks(1)
    retell = [s for s in specs if s.kind == "retell"][0]
    flow.start_task([s for s in specs if s.kind == "copy"][0])   # чтение идёт в паре с переписыванием
    task = flow.start_task(retell)
    clock = flow.platform.clock
    clock.advance(flow.cfg.read_min_s + 0.5)
    task.tick("")
    assert task.hide_passage()
    clock.advance(flow.cfg.retell_min_s + 1)
    assert not task.request_finish("коротко")                 # мало символов
    assert task.request_finish("т" * flow.cfg.retell_min_chars)
    task.tick("т" * flow.cfg.retell_min_chars)
    assert task.finished


def test_session_schedule(flow, wall):
    register(flow)
    run_session(flow, 1)
    n, status, ready = flow.current_session()
    assert n == 2 and status is SessionStatus.WAIT and ready is not None
    wall.now += dt.timedelta(hours=13)
    n, status, _ = flow.current_session()
    assert status is SessionStatus.AVAILABLE
    info = {i.number: i.status for i in flow.overview()}
    assert info[1] is SessionStatus.DONE and info[3] is SessionStatus.LOCKED


def test_events_outside_typing_and_paused_are_not_recorded(flow, fake_platform):
    register(flow)
    spec = flow.pending_tasks(1)[1]                  # пересказ: сначала чтение
    task = flow.start_task(spec)
    task.attach(object())
    src = fake_platform.sources[-1]
    src.emit(RawKeyEvent(True, 0x41, 0x1E, False, False, fake_platform.clock.now_ticks()))
    assert task.recorder.key_events == 0              # во время чтения не пишется
    fake_platform.clock.advance(6)
    task.tick("")
    task.hide_passage()
    task.focus_changed(False)
    src.emit(RawKeyEvent(True, 0x41, 0x1E, False, False, fake_platform.clock.now_ticks()))
    assert task.recorder.key_events == 0              # окно неактивно
    task.focus_changed(True)
    src.emit(RawKeyEvent(True, 0x41, 0x1E, False, False, fake_platform.clock.now_ticks()))
    assert task.recorder.key_events == 1


def test_crash_and_resume(flow, fake_platform):
    register(flow)
    spec = flow.pending_tasks(1)[0]
    task = flow.start_task(spec)
    task.attach(object())
    par = task.runner.current_paragraph[:60]
    feed(task, par)
    assert task.submit_paragraph(par) is Submit.NEXT
    feed(task, "Капли в облаке")
    task.checkpoint()
    # «сбой»: программа закрыта без завершения; часть последнего блока оборвана
    path = flow.store.record_path(1, "C1")
    data = path.read_bytes()
    path.write_bytes(data[:-5])
    fake_platform.clock.ticks = 5_000                  # после перезагрузки QPC начат заново
    assert flow.can_resume(spec)
    task2 = flow.start_task(spec, resume=True)
    assert task2.runner.paragraph == 1 and task2.recorder.segment == 1
    run_copy(flow, task2)
    c = flow.store.read_task(1, "C1")
    assert c.complete and {ch.seg for ch in c.chunks} == {0, 1}
    assert any(isinstance(it, Marker) and it.name is Mark.RESUME for _, _, it in c.items())


def test_restart_replaces_interrupted(flow):
    register(flow)
    spec = flow.pending_tasks(1)[0]
    t = flow.start_task(spec)
    t.attach(object())
    feed(t, "Облака")
    t.suspend()
    t2 = flow.start_task(spec, resume=False)
    assert t2.recorder.segment == 0
    c = flow.store.read_task(1, "C1")
    assert not any(isinstance(it, RawKeyEvent) for _, _, it in c.items())


def test_corrupted_record_cannot_resume(flow):
    register(flow)
    spec = flow.pending_tasks(1)[0]
    t = flow.start_task(spec)
    t.attach(object())
    feed(t, "Облака появляются")
    t.suspend()
    path = flow.store.record_path(1, "C1")
    data = bytearray(path.read_bytes())
    data[-20] ^= 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(IntegrityError):
        flow.start_task(spec, resume=True)


def test_event_limit(flow, cfg):
    register(flow)
    flow.cfg = cfg.__class__(**{**cfg.to_dict(), "max_events_per_task": 100})
    t = flow.start_task(flow.pending_tasks(1)[0])
    t.attach(object())
    feed(t, "Облака появляются там, где воздух становится холоднее, чем был")
    assert t.recorder.limit_reached and t.recorder.key_events == 100


def test_layout_check(flow, fake_platform):
    register(flow)
    assert flow.layout_ok()
    fake_platform.layout.lang = 0x0409
    assert not flow.layout_ok()
    fake_platform.layout.lang = None
    assert flow.layout_ok()


def test_delete_before_and_after_sending(flow):
    register(flow)
    t = flow.start_task(flow.pending_tasks(1)[0])
    run_copy(flow, t)
    assert flow.delete_task(1, "C1") is None             # ещё не отправлено
    assert not flow.store.record_path(1, "C1").exists()
    assert flow.store.task_state(1, "C1") == "deleted"
    run_session(flow, 1)                                  # остался пересказ
    req = flow.delete_task(1, "R1")
    assert req is not None and "deletion" in req.name


def test_withdraw_keeps_only_deletion_request(flow):
    register(flow)
    run_session(flow, 1)
    req = flow.withdraw()
    files = [p.name for p in flow.store.dir.rglob("*") if p.is_file()]
    assert files == [req.name]


def test_retention_purge(flow, wall):
    register(flow)
    run_session(flow, 1)
    wall.now = dt.datetime(2027, 2, 1, 9, 0, tzinfo=wall.now.tzinfo)
    assert flow.startup() == "expired"
    assert not any(p.is_file() for p in flow.store.dir.rglob("*"))
    with pytest.raises(ValueError):
        flow.register("P07-" + "0", True, "laptop")


def test_tampered_profile_rejected(flow):
    register(flow)
    p = flow.store.dir / "profile.kce"
    data = bytearray(p.read_bytes())
    data[20] ^= 1
    p.write_bytes(bytes(data))
    flow.store._key = None
    with pytest.raises(IntegrityError):
        flow.store.load()


def test_typed_text_not_logged(flow, caplog):
    caplog.set_level("DEBUG")
    register(flow)
    run_session(flow, 1)
    assert "Облака" not in caplog.text and "притягивает" not in caplog.text
