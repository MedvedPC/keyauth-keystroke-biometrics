"""Окно экрана проверки (безопасный режим, текущий рабочий стол).

Окно вводит пароль, снимает отметки нажатия и отпускания каждой клавиши по
высокоточным часам Python и возвращает службе пароль и список пар
``(t_down, t_up)`` в порядке ввода. Пароль не журналируется; после проверки
поле очищается.

Вынесено отдельно от платформенного запуска: то же окно можно проверить на
текущем рабочем столе, не переключая сеанс и не запуская процесс от SYSTEM.
"""
from __future__ import annotations

import os
import time
import tkinter as tk
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Optional

from .screen_protocol import (
    ProtocolError,
    ScreenDecision,
    ScreenRequest,
    ScreenResponse,
    read_message,
    write_message,
)

CLOCK = Callable[[], float]


class KeyTimingTracker:
    """Пары нажатие–отпускание для позиций пароля.

    Автоповтор не создаёт новую позицию; Backspace удаляет последнюю позицию,
    чтобы тайминги соответствовали итоговой строке. Незавершённые пары
    (клавиша ещё не отпущена) в результат не попадают и делают ввод дефектным.
    """

    def __init__(self, clock: CLOCK = time.perf_counter) -> None:
        self._clock = clock
        self._pressed: dict[str, Deque[float]] = {}
        self._slots: list[list[Optional[float]]] = []
        self._keys: list[str] = []

    def reset(self) -> None:
        self._pressed.clear()
        self._slots.clear()
        self._keys.clear()

    def on_down(self, keysym: str, char: str, repeat: bool = False) -> None:
        if keysym in ("BackSpace", "Delete"):
            if self._slots:
                self._slots.pop()
                self._keys.pop()
            return
        if repeat:
            return
        if not char or not char.isprintable():
            return
        # Автоповтор без отпускания: нажатие уже учитывается.
        if self._pressed.get(keysym):
            return
        down = self._clock()
        self._pressed.setdefault(keysym, deque()).append(down)
        self._slots.append([down, None])
        self._keys.append(keysym)

    def on_up(self, keysym: str) -> None:
        q = self._pressed.get(keysym)
        if not q:
            return
        down = q.popleft()
        up = self._clock()
        for i in range(len(self._slots) - 1, -1, -1):
            if self._slots[i][0] == down and self._slots[i][1] is None:
                self._slots[i][1] = up
                return

    def is_pressed(self, keysym: str) -> bool:
        return bool(self._pressed.get(keysym))

    @property
    def incomplete(self) -> bool:
        return any(up is None for _, up in self._slots)

    def key_times(self) -> list[tuple[float, float]]:
        if self.incomplete:
            return []
        return [(float(down), float(up)) for down, up in self._slots]  # type: ignore[misc]

    @property
    def count(self) -> int:
        return len(self._slots)


class ScreenApp:
    """Окно ввода пароля с проверкой длины и таймингов."""

    def __init__(self, root: tk.Tk, request: ScreenRequest,
                 submit: Callable[[str, list[tuple[float, float]], bool], ScreenDecision],
                 on_close: Optional[Callable[[], None]] = None,
                 injected: Optional[Callable[[], bool]] = None) -> None:
        self.root = root
        self.request = request
        self._submit = submit
        self._on_close = on_close
        self._injected = injected
        self._attempt = request.attempt
        self._closed = False
        self.tracker = KeyTimingTracker()

        root.title("keyauth — проверка")
        root.resizable(False, False)
        try:
            root.attributes("-topmost", True)
        except tk.TclError:
            pass
        frame = tk.Frame(root, padx=18, pady=14)
        frame.pack()
        tk.Label(frame, text=f"Учётная запись: {request.username}",
                 font=("Segoe UI", 11, "bold")).pack(anchor="w")
        tk.Label(frame, text="Введите пароль. Ритм ввода проверяется.",
                 font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 8))
        self.entry = tk.Entry(frame, show="*", width=36, font=("Segoe UI", 12))
        self.entry.pack(pady=4)
        self.entry.focus_set()
        self.status = tk.Label(frame, text="", fg="#8a1f1f", wraplength=360,
                               justify="left", font=("Segoe UI", 9))
        self.status.pack(anchor="w", pady=(4, 6))
        self.button = tk.Button(frame, text="Войти", width=14, command=self.submit)
        self.button.pack(pady=(2, 0))
        self.entry.bind("<KeyPress>", self._down, add="+")
        self.entry.bind("<KeyRelease>", self._up, add="+")
        self.entry.bind("<Return>", lambda _e: self.submit(), add="+")
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(150, self._focus)

    def _focus(self) -> None:
        try:
            self.root.focus_force()
            self.entry.focus_force()
        except tk.TclError:
            pass

    def _down(self, event: tk.Event) -> None:
        self.tracker.on_down(event.keysym, event.char or "",
                             repeat=self.tracker.is_pressed(event.keysym))

    def _up(self, event: tk.Event) -> None:
        self.tracker.on_up(event.keysym)

    def submit(self) -> None:
        if self._closed:
            return
        password = self.entry.get()
        times = self.tracker.key_times()
        if not password:
            self._show("Введите пароль.", clear=False)
            return
        if len(times) != len(password) or self.tracker.incomplete:
            self._show("Ввод с исправлениями не принят. Повторите пароль без Backspace.",
                       clear=True)
            return
        is_injected = bool(self._injected() if self._injected is not None else False)
        if is_injected:
            try:
                decision = self._submit(password, times, True)
            except ProtocolError:
                decision = ScreenDecision(False, "Обнаружен программный ввод.")
            self.status.configure(fg="#8a1f1f",
                                  text=decision.message or "Обнаружен программный ввод.")
            self.entry.configure(state="disabled")
            self.button.configure(state="disabled")
            self.root.after(1000, self.close)
            return
        try:
            decision = self._submit(password, times, False)
        except ProtocolError as exc:
            self._show(f"Ошибка канала проверки: {exc}", clear=False)
            return
        if decision.accepted:
            self.status.configure(fg="#1f6b2a", text=decision.message or "Проверка пройдена.")
            self.entry.configure(state="disabled")
            self.button.configure(state="disabled")
            self.root.after(700, self.close)
            return
        self._attempt += 1
        if self._attempt > self.request.max_attempts:
            self.status.configure(fg="#8a1f1f", text=decision.message or "Проверка не пройдена.")
            self.entry.configure(state="disabled")
            self.button.configure(state="disabled")
            self.root.after(1200, self.close)
            return
        self._show(decision.message or "Проверка не пройдена. Повторите ввод.", clear=True)

    def _show(self, message: str, clear: bool) -> None:
        self.status.configure(fg="#8a1f1f", text=message)
        self.tracker.reset()
        if clear:
            self.entry.delete(0, "end")
        self.entry.focus_set()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._on_close is not None:
            try:
                self._on_close()
            except Exception:  # noqa: BLE001 — закрытие не должно падать
                pass  # nosec B110 — ошибка закрытия не влияет на проверку
        try:
            self.root.destroy()
        except tk.TclError:
            pass


def _diag(message: str) -> None:
    """Диагностическая строка стенда в KEYAUTH_SCREEN_ERROR_LOG (если задан)."""
    path = os.environ.get("KEYAUTH_SCREEN_ERROR_LOG")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(message + "\n")
    except OSError:
        pass


def run_screen(request: ScreenRequest, inp, out,
               injected: Optional[Callable[[], bool]] = None) -> None:
    """Цикл экрана: запрос → ответ → решение службы; до принятия или лимита."""
    request.validate()
    root = tk.Tk()

    def submit(password: str, times: list[tuple[float, float]],
               injected: bool) -> ScreenDecision:
        response = ScreenResponse(password=password,
                                  key_times=[[d, u] for d, u in times],
                                  injected=injected)
        write_message(out, response)
        decision = read_message(inp)
        if not isinstance(decision, ScreenDecision):
            raise ProtocolError("ожидалось решение службы")
        return decision

    ScreenApp(root, request, submit, injected=injected)
    # Окно отрисовано и готово принимать ввод: отметка для обвязки стенда.
    root.update_idletasks()
    root.update()
    _diag("window ready")
    root.mainloop()


def run_demo(password: str = "test-password",  # nosec B107 — пароль демонстрации, не секрет
             username: str = "demo",
             injected: Optional[Callable[[], bool]] = None) -> None:
    """Демонстрация окна без службы: проверяет пароль и печатает тайминги.

    Пароль и набранный текст не печатаются; в stdout выводятся только длина
    пароля и число пар нажатие–отпускание.
    """
    root = tk.Tk()

    def submit(value: str, times: list[tuple[float, float]],
               injected: bool) -> ScreenDecision:
        ok = value == password and not injected
        print(f"[demo] длина пароля: {len(value)}; пар таймингов: {len(times)}; "
              f"injected={injected}; первая пара: {times[0] if times else None}",
              flush=True)
        if injected:
            return ScreenDecision(False, "Обнаружен программный ввод.")
        return ScreenDecision(ok, "Проверка пройдена." if ok else "Неверный пароль.")

    ScreenApp(root, ScreenRequest(username, 1, 3), submit, injected=injected)
    root.mainloop()
