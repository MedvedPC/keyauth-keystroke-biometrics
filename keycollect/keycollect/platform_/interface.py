"""Платформозависимые интерфейсы программы сбора (целевая ОС — Windows 10/11).

Реализации: windows/ — WinAPI через ctypes; tkcapture — запасной захват
средствами tkinter; fakes — управляемые фейки для тестов. Пакет назван
platform_, чтобы не перекрывать стандартный модуль platform (как в keyauth).

Захват клавиатуры — только события собственного окна программы: глобальные
хуки и Raw Input с RIDEV_INPUTSINK запрещены (правило Semgrep
keycollect-no-global-capture).
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable

from ..events import CharEvent, RawKeyEvent

KeyCallback = Callable[[RawKeyEvent | CharEvent], None]
LayoutCallback = Callable[[int], None]


class HighResClock(ABC):
    """Высокоточные часы (QueryPerformanceCounter)."""

    @abstractmethod
    def now_ticks(self) -> int: ...

    @abstractmethod
    def frequency(self) -> int: ...


class KeySource(ABC):
    """Источник событий клавиатуры одного виджета окна программы."""

    #: способ захвата, записывается в заголовок записи: subclass | tk | fake
    method: str = ""

    @abstractmethod
    def attach(self, widget: object, on_event: KeyCallback,
               on_layout: LayoutCallback | None = None) -> None:
        """Начинает получать события клавиатуры виджета."""

    @abstractmethod
    def detach(self) -> None:
        """Прекращает получение событий и восстанавливает оконную процедуру."""


class LayoutProbe(ABC):
    """Активная раскладка клавиатуры потока окна."""

    @abstractmethod
    def current_lang_id(self) -> int | None:
        """Идентификатор языка раскладки (0x0419 — русский) или None."""


class KeyProtector(ABC):
    """Защита локального ключа данных (DPAPI учётной записи участника)."""

    @abstractmethod
    def protect(self, secret: bytes) -> bytes: ...

    @abstractmethod
    def unprotect(self, blob: bytes) -> bytes: ...
