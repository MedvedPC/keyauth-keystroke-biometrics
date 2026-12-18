"""Запуск программы сбора: `python -m keycollect [--config PATH] [selftest]`.

Конфигурация ищется так: --config; иначе keycollect_config.json рядом с
исполняемым файлом (сборка .exe) или в текущем каталоге.
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .config import CollectConfig

CONFIG_NAME = "keycollect_config.json"
LOG = logging.getLogger("keycollect")


def find_config(arg: str | None) -> Path:
    """Путь к конфигурации участника."""
    if arg:
        return Path(arg)
    base = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path.cwd()
    return base / CONFIG_NAME


def _fatal(message: str) -> None:
    """Сообщение о невозможности запуска: в журнал и окном (сборка .exe без консоли)."""
    LOG.error("%s", message)
    try:
        import tkinter as tk
        from tkinter import messagebox
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Программа сбора", message)
        root.destroy()
    except Exception:  # нет графической среды — остаётся сообщение в журнале
        LOG.error("окно с сообщением показать не удалось")


def main(argv: list[str] | None = None) -> int:
    """Точка входа программы участника."""
    parser = argparse.ArgumentParser(prog="keycollect", description="Сбор данных "
                                     "клавиатурного почерка (участник)")
    parser.add_argument("--config", help="путь к keycollect_config.json")
    parser.add_argument("command", nargs="?", choices=["run", "selftest"], default="run")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    path = find_config(args.config)
    try:
        cfg = CollectConfig.from_file(path)
    except (OSError, ValueError) as exc:
        _fatal(f"Не прочитан файл настроек {path.name}: {exc}. "
               "Он должен лежать рядом с программой; обратитесь к экспериментатору.")
        return 2

    if args.command == "selftest":
        from .selftest import run_selftest_window
        run_selftest_window(cfg)
        return 0

    import tkinter as tk
    from tkinter import messagebox

    from .consent import load_consent
    from .flow import CollectFlow
    from .platform_.select import make_platform
    from .texts import TextsError, load_texts
    from .ui.app import CollectApp

    try:
        cfg.public_key_bytes()
        texts = load_texts(cfg.texts_path or None)
        consent_text, consent_sha = load_consent(cfg.consent_path or None)
        platform = make_platform(cfg)
    except (OSError, ValueError, TextsError) as exc:
        _fatal(f"Программа не может быть запущена: {exc}")
        return 2
    root = tk.Tk()
    app = CollectApp(root, CollectFlow(cfg, texts, platform, consent_sha), consent_text)
    try:
        app.start()
    except Exception:  # непредвиденная ошибка: без подробностей, содержащих ввод
        LOG.error("Непредвиденная ошибка при запуске")
        messagebox.showerror("Ошибка", "Программа не может продолжить работу. "
                             "Сообщите экспериментатору.")
        return 1
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
