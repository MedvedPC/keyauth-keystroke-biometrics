"""Выбор реализации платформы по ОС и конфигурации."""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..config import CollectConfig
from .interface import HighResClock, KeyProtector, KeySource, LayoutProbe


@dataclass
class Platform:
    """Набор платформенных реализаций для программы сбора."""
    name: str                                   # windows | dev | fake
    clock: HighResClock
    make_key_source: Callable[[], KeySource]
    layout: LayoutProbe
    protector: KeyProtector
    data_dir: Path


def default_data_dir() -> Path:
    """%LOCALAPPDATA%\\keycollect на Windows, ~/.local/share/keycollect иначе."""
    base = os.environ.get("LOCALAPPDATA")
    if sys.platform == "win32" and base:
        return Path(base) / "keycollect"
    return Path.home() / ".local" / "share" / "keycollect"


def make_platform(cfg: CollectConfig) -> Platform:
    """Создаёт реализацию платформы; вне Windows — только в режиме разработки.

    Raises:
        OSError: если ОС не Windows и режим разработки не разрешён.
    """
    data_dir = Path(cfg.data_dir) if cfg.data_dir else default_data_dir()
    if sys.platform == "win32":
        from .tkcapture import TkKeySource
        from .windows.capture import WindowsSubclassKeySource
        from .windows.clock import WindowsClock
        from .windows.dpapi import DpapiKeyProtector
        from .windows.layout import WindowsLayoutProbe
        clock = WindowsClock()
        if cfg.capture_method == "subclass":
            def factory() -> KeySource:
                return WindowsSubclassKeySource(clock)
        else:
            def factory() -> KeySource:
                return TkKeySource(clock)
        return Platform("windows", clock, factory, WindowsLayoutProbe(),
                        DpapiKeyProtector(), data_dir)
    if not cfg.allow_non_windows_dev:
        raise OSError("программа сбора работает на Windows 10/11 "
                      "(режим разработки: allow_non_windows_dev)")
    from .tkcapture import DevFileKeyProtector, NullLayoutProbe, PerfCounterClock, TkKeySource
    clock = PerfCounterClock()
    return Platform("dev", clock, lambda: TkKeySource(clock), NullLayoutProbe(),
                    DevFileKeyProtector(data_dir), data_dir)
