"""Окно программы сбора (tkinter).

Интерфейс только показывает экраны и передаёт действия участника в
CollectFlow/TaskSession; логика сбора и записи — в keycollect.flow.

Что видит участник: текущий абзац или отрывок, своё поле ввода, номер
абзаца, оставшееся время с точностью до минуты (на чтении — секунды),
подсказки. Что скрыто: скорость, ошибки, отметки времени, счётчик секунд
набора. Вставка из буфера обмена и контекстное меню в поле ввода отключены.
"""
from __future__ import annotations

import sys
import tkinter as tk
from tkinter import messagebox, ttk

from ..crypto import IntegrityError
from ..flow import CollectFlow, TaskSession
from ..localstore import KEYBOARD_TYPES
from ..plan import SessionStatus, TaskSpec
from ..runner import Phase, Submit

TICK_MS = 200
_FONT = ("Segoe UI", 12) if sys.platform == "win32" else ("DejaVu Sans", 11)
_TEXT_FONT = ("Segoe UI", 13) if sys.platform == "win32" else ("DejaVu Sans", 12)
_TITLE_FONT = (_FONT[0], 15, "bold")
_STATUS_RU = {
    SessionStatus.DONE: "завершена",
    SessionStatus.IN_PROGRESS: "начата, не завершена",
    SessionStatus.AVAILABLE: "доступна",
    SessionStatus.WAIT: "будет доступна",
    SessionStatus.LOCKED: "после предыдущей",
}
_TASK_STATE_RU = {"complete": "выполнено", "interrupted": "прервано", "deleted": "удалено"}
_KIND_RU = {"copy": "переписывание", "retell": "пересказ"}
_BLOCKED = ("<<Paste>>", "<<PasteSelection>>", "<Control-v>", "<Control-V>",
            "<Shift-Insert>", "<Button-2>", "<Button-3>", "<<Cut>>")


class CollectApp:
    """Главное окно и экраны программы сбора."""

    def __init__(self, root: tk.Tk, flow: CollectFlow, consent_text: str) -> None:
        self.root = root
        self.flow = flow
        self.consent_text = consent_text
        self.task: TaskSession | None = None
        self.queue: list[TaskSpec] = []
        self.session_no: int | None = None
        self._had_focus = True
        self._input: tk.Text | None = None
        self._tick_id: str | None = None
        root.title("Сбор данных клавиатурного почерка")
        root.geometry("980x720")
        root.minsize(760, 560)
        root.option_add("*Font", _FONT)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.body = ttk.Frame(root, padding=16)
        self.body.pack(fill="both", expand=True)

    # --- общие элементы ------------------------------------------------
    def _clear(self) -> None:
        if self._tick_id is not None:
            self.root.after_cancel(self._tick_id)
            self._tick_id = None
        for w in self.body.winfo_children():
            w.destroy()
        self._input = None

    def _title(self, text: str) -> None:
        ttk.Label(self.body, text=text, font=_TITLE_FONT).pack(anchor="w", pady=(0, 10))

    def _para(self, text: str, **kw) -> ttk.Label:
        lbl = ttk.Label(self.body, text=text, wraplength=920, justify="left", **kw)
        lbl.pack(anchor="w", fill="x", pady=4)
        return lbl

    def _buttons(self, *items: tuple[str, object]) -> ttk.Frame:
        bar = ttk.Frame(self.body)
        bar.pack(anchor="w", pady=10)
        for text, cmd in items:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=(0, 8))
        return bar

    def _make_input(self, height: int = 9) -> tk.Text:
        txt = tk.Text(self.body, height=height, wrap="word", font=_TEXT_FONT, undo=False)
        txt.pack(fill="both", expand=True, pady=6)
        for seq in _BLOCKED:
            txt.bind(seq, lambda _e: "break")
        txt.focus_set()
        self._input = txt
        return txt

    def _input_text(self) -> str:
        return self._input.get("1.0", "end-1c") if self._input is not None else ""

    def _error(self, text: str) -> None:
        messagebox.showerror("Ошибка", text, parent=self.root)

    # --- запуск ----------------------------------------------------------
    def start(self) -> None:
        state = self.flow.startup()
        if state == "expired":
            messagebox.showinfo("Исследование завершено",
                                "Срок исследования истёк. Данные программы на этом "
                                "компьютере удалены.", parent=self.root)
            self.root.destroy()
            return
        if state == "new":
            self.show_welcome()
        else:
            self.show_menu()

    def show_welcome(self) -> None:
        self._clear()
        self._title("Добро пожаловать")
        self._para("Введите код участника, который вам выдал экспериментатор "
                   "(он указан на бланке согласия), например P07-3.")
        entry = ttk.Entry(self.body, width=12)
        entry.pack(anchor="w", pady=6)
        entry.focus_set()

        def next_() -> None:
            from ..codes import parse_code
            try:
                parse_code(entry.get())
            except ValueError:
                self._error("Код введён неверно. Проверьте код на бланке согласия.")
                return
            self.show_consent(entry.get())
        self._buttons(("Далее", next_), ("Выход", self.root.destroy))

    def show_consent(self, code: str) -> None:
        self._clear()
        self._title("Согласие на участие")
        frame = ttk.Frame(self.body)
        frame.pack(fill="both", expand=True)
        box = tk.Text(frame, height=20, wrap="word", font=_FONT)
        bar = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        box.configure(yscrollcommand=bar.set)
        box.insert("1.0", self.consent_text)
        box.configure(state="disabled")
        bar.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)
        agreed = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.body, text="Я прочитал(а) текст и согласен(на) участвовать",
                        variable=agreed).pack(anchor="w", pady=8)

        def next_() -> None:
            if not agreed.get():
                self._error("Без согласия участие невозможно.")
                return
            self.show_keyboard(code)
        self._buttons(("Далее", next_), ("Отказаться и выйти", self.root.destroy))

    def show_keyboard(self, code: str) -> None:
        self._clear()
        self._title("Ваша клавиатура")
        self._para("На какой клавиатуре вы будете набирать текст? Ответ необязателен; "
                   "пожалуйста, используйте одну и ту же клавиатуру во всех сессиях.")
        choice = tk.StringVar(value="unknown")
        labels = {"laptop": "встроенная клавиатура ноутбука",
                  "external": "внешняя клавиатура", "unknown": "не хочу указывать"}
        for k in KEYBOARD_TYPES:
            ttk.Radiobutton(self.body, text=labels[k], value=k, variable=choice).pack(anchor="w")

        def next_() -> None:
            try:
                self.flow.register(code, True, choice.get())
            except (ValueError, FileExistsError, OSError):
                self._error("Не удалось создать профиль участника.")
                return
            self.show_menu()
        self._buttons(("Готово", next_))

    # --- меню ------------------------------------------------------------
    def show_menu(self) -> None:
        self._clear()
        self.task = None
        self._title(f"Участник {self.flow.store.participant}")
        for info in self.flow.overview():
            text = f"Сессия {info.number}: {_STATUS_RU[info.status]}"
            if info.status is SessionStatus.WAIT and info.available_at:
                text += " " + info.available_at.strftime("%d.%m в %H:%M")
            self._para(text)
        n, status, ready = self.flow.current_session()
        buttons: list[tuple[str, object]] = []
        if n is not None and status in (SessionStatus.AVAILABLE, SessionStatus.IN_PROGRESS):
            buttons.append((f"Начать сессию {n}", lambda: self.begin_session(n)))
        elif n is None:
            self._para("Все сессии завершены. Спасибо за участие! Не забудьте отправить "
                       "файлы результатов экспериментатору.")
        buttons += [("Мои данные", self.show_mydata), ("Файлы для отправки", self.show_outbox),
                    ("Выход", self.root.destroy)]
        self._buttons(*buttons)
        ttk.Separator(self.body).pack(fill="x", pady=16)
        ttk.Button(self.body, text="Отозвать согласие и удалить все данные",
                   command=self.withdraw).pack(anchor="w")

    def show_outbox(self) -> None:
        self._clear()
        self._title("Файлы для отправки экспериментатору")
        self._para("Отправьте экспериментатору файлы .kcpkg из папки ниже любым удобным "
                   "способом (почта, мессенджер, флешка). Файлы зашифрованы: прочитать их "
                   "может только экспериментатор.")
        path = str(self.flow.store.outbox)
        ent = ttk.Entry(self.body, width=90)
        ent.insert(0, path)
        ent.configure(state="readonly")
        ent.pack(anchor="w", pady=6)
        files = sorted(p.name for p in self.flow.store.outbox.glob("*.kcpkg")) \
            if self.flow.store.outbox.is_dir() else []
        self._para("\n".join(files) if files else "Файлов пока нет.")

        def copy() -> None:
            self.root.clipboard_clear()
            self.root.clipboard_append(path)
        self._buttons(("Скопировать путь к папке", copy), ("В меню", self.show_menu))

    # --- сессия ----------------------------------------------------------
    def begin_session(self, n: int) -> None:
        self.session_no = n
        self.queue = self.flow.pending_tasks(n)
        if self.flow.needs_warmup(n):
            self.show_warmup()
        else:
            self.next_task()

    def show_warmup(self) -> None:
        self._clear()
        self._title("Разминка (не записывается)")
        self._para("Перепишите текст ниже, чтобы привыкнуть к окну программы. "
                   "Набор не записывается. Когда будете готовы, нажмите «Завершить разминку».")
        self._para("\n\n".join(self.flow.texts.warmup_paragraphs), font=_TEXT_FONT)
        self._make_input(6)

        def done() -> None:
            self.flow.mark_warmup_done()
            self.next_task()
        self._buttons(("Завершить разминку", done))

    def next_task(self) -> None:
        if not self.queue:
            self.finish_session()
            return
        if not self.flow.layout_ok():
            self.show_layout_wait()
            return
        spec = self.queue[0]
        resume = False
        if self.flow.can_resume(spec):
            resume = messagebox.askyesno(
                "Задание прервано",
                "Это задание было прервано. Продолжить с места остановки?\n"
                "«Нет» — начать задание заново (прежняя запись будет удалена).",
                parent=self.root)
        try:
            self.task = self.flow.start_task(spec, resume=resume)
        except IntegrityError:
            self._error("Запись прерванного задания повреждена; задание начнётся заново.")
            self.task = self.flow.start_task(spec, resume=False)
        if spec.kind == "copy":
            self.show_copy()
        else:
            self.show_reading()

    def show_layout_wait(self) -> None:
        self._clear()
        self._title("Переключите раскладку")
        self._para("Включите русскую раскладку клавиатуры (обычно Alt+Shift или Win+Пробел). "
                   "Задание начнётся автоматически.")
        self._buttons(("В меню", self.show_menu))

        def poll() -> None:
            if self.flow.layout_ok():
                self.next_task()
            else:
                self._tick_id = self.root.after(500, poll)
        self._tick_id = self.root.after(500, poll)

    def _header(self) -> ttk.Label:
        lbl = ttk.Label(self.body, text="", font=_TITLE_FONT)
        lbl.pack(anchor="w")
        return lbl

    def show_copy(self) -> None:
        self._clear()
        task = self.task
        self._hdr = self._header()
        self._time = self._para("")
        self._pause = ttk.Label(self.body, text="", foreground="#b00020")
        self._pause.pack(anchor="w")
        self._src = self._para("", font=_TEXT_FONT)
        self._hint = self._para("Наберите абзац в поле ниже так, как вам удобно; ошибки можно "
                                "исправлять. В конце абзаца нажмите Enter.")
        inp = self._make_input()
        inp.bind("<Return>", self._on_enter)
        inp.bind("<KP_Enter>", self._on_enter)
        task.attach(inp)
        self._refresh_copy()
        self._schedule()

    def _refresh_copy(self) -> None:
        r = self.task.runner
        self._hdr.configure(text=f"Сессия {self.session_no} · Переписывание · "
                                 f"Абзац {r.paragraph + 1} из {len(r.paragraphs)}")
        self._src.configure(text=r.current_paragraph)
        if r.phase is Phase.GRACE:
            self._time.configure(text="Время вышло — допишите текущий абзац и нажмите Enter.")
        else:
            self._time.configure(text=f"Осталось около {r.minutes_left(self._now())} мин")

    def _now(self) -> int:
        return self.flow.platform.clock.now_ticks()

    def _on_enter(self, _event=None) -> str:
        res = self.task.submit_paragraph(self._input_text())
        if res is Submit.TOO_SHORT:
            self._hint.configure(text="Абзац набран не полностью. Допишите его и нажмите Enter.")
        elif res is Submit.NEXT:
            self._input.delete("1.0", "end")
            self._hint.configure(text="Следующий абзац. В конце абзаца нажмите Enter.")
            self._refresh_copy()
        elif res is Submit.DONE:
            self.task_done()
        return "break"

    def show_reading(self) -> None:
        self._clear()
        self._title(f"Сессия {self.session_no} · Пересказ · Чтение")
        self._para("Прочитайте отрывок. Затем он будет скрыт, и вы перескажете его своими "
                   "словами. Вернуться к отрывку будет нельзя.")
        self._para(self.task.runner.passage, font=_TEXT_FONT)
        self._time = self._para("")
        self._pause = ttk.Label(self.body, text="", foreground="#b00020")
        self._pause.pack(anchor="w")
        bar = ttk.Frame(self.body)
        bar.pack(anchor="w", pady=10)
        self._hide_btn = ttk.Button(bar, text="Начать пересказ", state="disabled",
                                    command=self._on_hide)
        self._hide_btn.pack(side="left")
        self._refresh_reading()
        self._schedule()

    def _refresh_reading(self) -> None:
        r = self.task.runner
        now = self._now()
        self._time.configure(text=f"Отрывок скроется через {r.read_seconds_left(now)} с")
        self._hide_btn.configure(state="normal" if r.can_hide(now) else "disabled")

    def _on_hide(self) -> None:
        if self.task.hide_passage():
            self.show_retell()

    def show_retell(self) -> None:
        self._clear()
        self._hdr = self._header()
        self._hdr.configure(text=f"Сессия {self.session_no} · Пересказ")
        self._time = self._para("")
        self._pause = ttk.Label(self.body, text="", foreground="#b00020")
        self._pause.pack(anchor="w")
        self._para("Перескажите прочитанный отрывок своими словами — так подробно, как "
                   "сможете. Ошибки можно исправлять.")
        inp = self._make_input(14)
        inp.bind("<Key>", self._disarm_finish, add="+")
        self._finish_bar = ttk.Frame(self.body)
        self._finish_bar.pack(anchor="w", pady=6)
        self._finish_btn = ttk.Button(self._finish_bar, text="Завершить пересказ",
                                      state="disabled", command=self._on_finish)
        self._finish_btn.pack(side="left")
        self._finish_hint = ttk.Label(self._finish_bar, text="", foreground="#555555")
        self._finish_hint.pack(side="left", padx=8)
        self._finish_armed = False
        self._finish_disarm_id = None
        self.task.attach(inp)
        self._refresh_retell()
        self._schedule()

    def _refresh_retell(self) -> None:
        r = self.task.runner
        ready = r.finish_ready(self._now(), len(self._input_text().strip()))
        if r.phase is Phase.GRACE:
            self._time.configure(text="Время вышло — допишите предложение (поставьте точку) "
                                      "или нажмите «Завершить».")
        else:
            self._time.configure(text=f"Осталось около {r.minutes_left(self._now())} мин")
        self._finish_btn.configure(state="normal" if ready else "disabled")
        if not ready and self._finish_armed:
            self._disarm_finish()
        if not ready and r.phase is not Phase.GRACE:
            left_s = max(0, self.flow.cfg.retell_min_s - int(r.elapsed_s(self._now())))
            self._finish_hint.configure(
                text=f"Завершить можно через {max(1, left_s // 60)} мин или после "
                     f"{self.flow.cfg.retell_min_chars} набранных символов")

    def _on_finish(self) -> None:
        """После истечения времени — завершение сразу; досрочно — с подтверждением."""
        if not self.task or self.task.finished:
            return
        if self.task.runner.phase is Phase.GRACE:       # время вышло: подтверждение не нужно
            self._disarm_finish()
            if self.task.request_finish(self._input_text()):
                self._tick()
            return
        if not self._finish_armed:
            self._finish_armed = True
            self._finish_btn.configure(text="Точно завершить? Нажмите ещё раз")
            self._finish_disarm_id = self.root.after(8000, self._disarm_finish)
            return
        self._disarm_finish()
        if self.task.request_finish(self._input_text()):
            self._tick()

    def _disarm_finish(self, _event=None) -> None:
        self._finish_armed = False
        if self._finish_disarm_id is not None:
            self.root.after_cancel(self._finish_disarm_id)
            self._finish_disarm_id = None
        self._finish_btn.configure(text="Завершить пересказ")

    def _schedule(self) -> None:
        self._tick_id = self.root.after(TICK_MS, self._tick)

    def _tick(self) -> None:
        if self._tick_id is not None:          # вызов вне расписания (кнопка): один цикл
            self.root.after_cancel(self._tick_id)
        self._tick_id = None
        task = self.task
        if task is None or task.finished:
            return
        has_focus = self.root.focus_displayof() is not None
        if has_focus != self._had_focus:
            self._had_focus = has_focus
            task.focus_changed(has_focus)
            self._pause.configure(text="" if has_focus else
                                  "Пауза: окно программы неактивно. Вернитесь в окно, "
                                  "время задания остановлено.")
        was_reading = task.runner.phase is Phase.READING
        task.tick(self._input_text())
        if task.finished:
            self.task_done()
            return
        if was_reading:
            if task.runner.phase is Phase.READING:
                self._refresh_reading()
            else:
                self.show_retell()
                return
        elif task.spec.kind == "copy":
            self._refresh_copy()
        else:
            self._refresh_retell()
        self._schedule()

    def task_done(self) -> None:
        self.task = None
        if self.queue:
            self.queue.pop(0)
        if self.queue:
            self._clear()
            self._title("Задание выполнено")
            self._para("Следующее задание — пересказ. Сначала вы прочитаете отрывок "
                       "(около полутора минут), затем перескажете его.")
            self._buttons(("Продолжить", self.next_task))
        else:
            self.finish_session()

    def finish_session(self) -> None:
        n = self.session_no
        try:
            path = self.flow.finish_session(n)
        except (ValueError, OSError):
            self._error("Не удалось подготовить файл результатов. Сообщите экспериментатору.")
            self.show_menu()
            return
        self._clear()
        self._title(f"Сессия {n} завершена. Спасибо!")
        self._para("Файл результатов готов. Отправьте его экспериментатору:")
        ent = ttk.Entry(self.body, width=100)
        ent.insert(0, str(path))
        ent.configure(state="readonly")
        ent.pack(anchor="w", pady=6)

        def copy() -> None:
            self.root.clipboard_clear()
            self.root.clipboard_append(str(path))
        self._buttons(("Скопировать путь", copy), ("В меню", self.show_menu))

    # --- мои данные -------------------------------------------------------
    def show_mydata(self) -> None:
        self._clear()
        self._title("Мои данные")
        self._para("Здесь виден текст, который вы набрали в заданиях. Любое задание можно "
                   "удалить. Коды клавиш и моменты нажатий хранятся вместе с текстом.")
        tasks = self.flow.store.list_tasks()
        lb = tk.Listbox(self.body, height=8)
        lb.pack(fill="x")
        for s, t, state in tasks:
            kind = "copy" if t.startswith("C") else "retell"
            lb.insert("end", f"Сессия {s} · {t} · {_KIND_RU[kind]} · {_TASK_STATE_RU[state]}")
        view = tk.Text(self.body, height=12, wrap="word", font=_TEXT_FONT)
        view.pack(fill="both", expand=True, pady=6)
        view.configure(state="disabled")

        def selected():
            sel = lb.curselection()
            return tasks[sel[0]] if sel else None

        def on_select(_e=None) -> None:
            item = selected()
            view.configure(state="normal")
            view.delete("1.0", "end")
            if item and item[2] != "deleted":
                try:
                    view.insert("1.0", "\n\n".join(self.flow.typed_text(item[0], item[1])))
                except (IntegrityError, OSError, ValueError):
                    view.insert("1.0", "Запись не читается (повреждена).")
            view.configure(state="disabled")
        lb.bind("<<ListboxSelect>>", on_select)

        def delete() -> None:
            item = selected()
            if not item or item[2] == "deleted":
                return
            if not messagebox.askyesno("Удаление", "Удалить выбранное задание? Отменить "
                                       "удаление нельзя.", parent=self.root):
                return
            try:
                req = self.flow.delete_task(item[0], item[1])
            except (KeyError, OSError, ValueError):
                self._error("Не удалось удалить задание.")
                return
            if req is not None:
                messagebox.showinfo("Запрос на удаление",
                                    "Задание уже было отправлено экспериментатору. Отправьте "
                                    f"ему файл запроса на удаление:\n{req}", parent=self.root)
            self.show_mydata()
        self._buttons(("Удалить задание", delete), ("В меню", self.show_menu))

    def withdraw(self) -> None:
        if not messagebox.askyesno("Отзыв согласия", "Удалить все ваши данные на этом "
                                   "компьютере? Участие будет прекращено.", parent=self.root):
            return
        try:
            req = self.flow.withdraw()
        except (OSError, ValueError):
            self._error("Не удалось удалить данные.")
            return
        text = "Ваши данные на этом компьютере удалены."
        if req is not None:
            text += ("\nЧасть данных уже была отправлена. Отправьте экспериментатору файл "
                     f"запроса на удаление:\n{req}")
        messagebox.showinfo("Готово", text, parent=self.root)
        self.root.destroy()

    def on_close(self) -> None:
        if self.task is not None and not self.task.finished:
            if not messagebox.askyesno("Задание не завершено",
                                       "Выйти? Задание можно будет продолжить позже с "
                                       "места остановки.", parent=self.root):
                return
            self.task.suspend()
        self.root.destroy()
