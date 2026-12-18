"""Общая проверка платформы для адаптеров Windows."""
from __future__ import annotations

import sys


def ensure_windows() -> None:
    """Ошибка OSError, если код запущен не на Windows."""
    if sys.platform != "win32":
        raise OSError("адаптер доступен только на Windows")
