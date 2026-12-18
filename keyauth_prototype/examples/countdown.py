"""Окно обратного отсчёта перед ручной проверкой стенда."""
from __future__ import annotations

import tkinter as tk


def countdown(seconds: int, text: str, title: str = "keyauth — стенд") -> bool:
    """Показывает отсчёт; True — дождались, False — нажали «Отмена»."""
    root = tk.Tk()
    root.title(title)
    root.resizable(False, False)
    root.attributes("-topmost", True)
    frame = tk.Frame(root, padx=18, pady=14)
    frame.pack()
    label = tk.Label(frame, text=text, wraplength=460, justify="left",
                     font=("Segoe UI", 10))
    label.pack(anchor="w")
    left = tk.Label(frame, text=f"Осталось: {seconds} с", font=("Segoe UI", 12, "bold"))
    left.pack(anchor="w", pady=(8, 4))
    result = {"ok": False}

    def cancel() -> None:
        result["ok"] = False
        root.destroy()

    tk.Button(frame, text="Отмена", width=14, command=cancel).pack(pady=(4, 0))

    def tick(n: int) -> None:
        if n <= 0:
            result["ok"] = True
            root.destroy()
            return
        left.configure(text=f"Осталось: {n} с")
        root.after(1000, lambda: tick(n - 1))

    root.after(1000, lambda: tick(seconds - 1))
    root.mainloop()
    return result["ok"]
