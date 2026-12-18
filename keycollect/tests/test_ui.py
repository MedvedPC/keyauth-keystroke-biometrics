"""Проверка окна программы (tkinter) на фейках платформы; нужен дисплей (Xvfb)."""
import os
import sys

import pytest

tk = pytest.importorskip("tkinter")
pytestmark = pytest.mark.skipif(sys.platform != "win32" and not os.environ.get("DISPLAY"),
                                reason="нет дисплея (запуск: xvfb-run pytest)")

from dataclasses import replace  # noqa: E402

from keycollect.codes import make_code  # noqa: E402
from keycollect.consent import load_consent as _load_consent  # noqa: E402
from keycollect.flow import CollectFlow  # noqa: E402
from keycollect.consent import load_consent  # noqa: E402
from keycollect.runner import Phase  # noqa: E402
from keycollect.ui.app import CollectApp  # noqa: E402
from synthetic import type_text  # noqa: E402


@pytest.fixture
def app(flow):
    root = tk.Tk()
    root.focus_displayof = lambda: root          # без оконного менеджера фокуса нет
    a = CollectApp(root, flow, load_consent()[0])
    yield a
    try:
        root.destroy()
    except tk.TclError:
        pass


def pump(app):
    app.root.update_idletasks()
    app.root.update()


def type_into(app, text):
    clock = app.flow.platform.clock
    src = app.flow.platform.sources[-1]
    assert src.widget is app._input                 # захват подключён к полю ввода
    evs, end = type_text(text, clock.now_ticks() + 1000, clock.frequency())
    for ev in evs:
        clock.ticks = max(clock.ticks, ev.t_ticks)
        src.emit(ev)
    clock.ticks = end
    app._input.insert("end", text)


def test_full_session_through_window(app, flow):
    app.start()
    pump(app)
    app.show_consent(make_code(3))
    app.show_keyboard(make_code(3))
    flow.register(make_code(3), True, "laptop")
    app.show_menu()
    pump(app)
    app.begin_session(1)
    pump(app)
    assert app.body.winfo_children()                # экран разминки
    flow.mark_warmup_done()
    app.next_task()
    pump(app)
    task = app.task
    assert task.spec.kind == "copy"
    # вставка из буфера заблокирована
    assert app._input.bind("<<Paste>>")
    for i in range(4):
        par = task.runner.current_paragraph[:50]
        type_into(app, par)
        app._on_enter()
        pump(app)
    assert task.finished and flow.store.task_state(1, "C1") == "complete"
    app.next_task()                                   # «Продолжить» -> пересказ
    pump(app)
    task = app.task
    assert task.runner.phase is Phase.READING and app._input is None
    flow.platform.clock.advance(flow.cfg.read_min_s + 1)
    app._tick()
    assert str(app._hide_btn["state"]) == "normal"
    app._on_hide()
    pump(app)
    type_into(app, "Луна притягивает воду.")
    flow.platform.clock.advance(flow.cfg.retell_duration_s + 1)
    app._tick()
    assert task.runner.phase is Phase.GRACE
    app._on_finish()
    pump(app)
    assert task.finished
    assert flow.store.session_state(1)["completed"]
    assert list(flow.store.outbox.glob("*.kcpkg"))


def test_pause_on_focus_loss(app, flow):
    flow.startup()
    flow.register(make_code(4), True, "unknown")
    app.begin_session(1)
    flow.mark_warmup_done()
    app.next_task()
    pump(app)
    app.root.focus_displayof = lambda: None
    app._tick()
    assert app.task.runner.paused and "Пауза" in app._pause["text"]
    app.root.focus_displayof = lambda: app.root
    app._tick()
    assert not app.task.runner.paused


def test_mydata_screen(app, flow):
    from helpers import run_session
    flow.startup()
    flow.register(make_code(5), True, "laptop")
    run_session(flow, 1)
    app.show_mydata()
    pump(app)
    lb = [w for w in app.body.winfo_children() if isinstance(w, tk.Listbox)][0]
    assert lb.size() == 2


def test_retell_early_finish_button(cfg, texts, fake_platform):
    """Досрочное завершение пересказа через окно: порог, подтверждение, завершение."""
    cfg2 = replace(cfg, retell_min_s=0, retell_min_chars=20)
    flow2 = CollectFlow(cfg2, texts, fake_platform, _load_consent()[1])
    root = tk.Tk()
    root.focus_displayof = lambda: root
    app = CollectApp(root, flow2, _load_consent()[0])
    try:
        app.start()
        pump(app)
        app.show_consent(make_code(4))
        app.show_keyboard(make_code(4))
        flow2.register(make_code(4), True, "laptop")
        app.show_menu()
        pump(app)
        app.begin_session(1)
        pump(app)
        flow2.mark_warmup_done()
        app.next_task()                                   # переписывание
        pump(app)
        task = app.task
        for _ in range(4):
            par = task.runner.current_paragraph[:50]
            type_into(app, par)
            app._on_enter()
            pump(app)
        assert task.finished
        app.next_task()                                   # пересказ
        pump(app)
        task = app.task
        flow2.platform.clock.advance(flow2.cfg.read_min_s + 1)
        app._tick()
        pump(app)
        app._on_hide()
        pump(app)
        # мало символов — кнопка недоступна
        assert str(app._finish_btn["state"]) == "disabled"
        type_into(app, "Пересказ текста своими словами. " * 2)
        flow2.platform.clock.advance(1)
        app._tick()
        pump(app)
        assert str(app._finish_btn["state"]) == "normal"
        # первое нажатие — подтверждение, задание ещё не завершено
        app._on_finish()
        pump(app)
        assert app._finish_armed and not task.finished
        # второе нажатие — завершение
        app._on_finish()
        pump(app)
        assert task.finished
        assert flow2.store.task_state(1, "R1") == "complete"
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass
