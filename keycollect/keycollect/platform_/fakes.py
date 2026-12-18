"""Управляемые фейки платформы для тестов (как keyauth.platform_.fakes)."""
from __future__ import annotations

from ..events import CharEvent, RawKeyEvent
from .interface import HighResClock, KeyCallback, KeyProtector, KeySource, LayoutCallback, LayoutProbe


class FakeClock(HighResClock):
    """Часы с ручной установкой времени; частота как у QPC Windows 10 (10 МГц)."""

    def __init__(self, freq: int = 10_000_000, start_ticks: int = 1_000_000) -> None:
        self._freq = freq
        self.ticks = start_ticks

    def now_ticks(self) -> int:
        return self.ticks

    def frequency(self) -> int:
        return self._freq

    def advance(self, seconds: float) -> int:
        self.ticks += int(round(seconds * self._freq))
        return self.ticks


class FakeKeySource(KeySource):
    """Источник событий, в который тест подаёт события вручную."""
    method = "fake"

    def __init__(self) -> None:
        self._cb: KeyCallback | None = None
        self._layout_cb: LayoutCallback | None = None
        self.widget: object = None

    def attach(self, widget: object, on_event: KeyCallback,
               on_layout: LayoutCallback | None = None) -> None:
        self.widget = widget
        self._cb = on_event
        self._layout_cb = on_layout

    def detach(self) -> None:
        self._cb = None
        self._layout_cb = None

    @property
    def attached(self) -> bool:
        return self._cb is not None

    def emit(self, ev: RawKeyEvent | CharEvent) -> None:
        if self._cb is not None:
            self._cb(ev)

    def emit_layout(self, lang: int) -> None:
        if self._layout_cb is not None:
            self._layout_cb(lang)


class FakeLayoutProbe(LayoutProbe):
    def __init__(self, lang: int | None = 0x0419) -> None:
        self.lang = lang

    def current_lang_id(self) -> int | None:
        return self.lang


class FakeKeyProtector(KeyProtector):
    """Обратимое преобразование с проверкой метки — только для тестов."""
    _TAG = b"FAKEDPAPI"

    def protect(self, secret: bytes) -> bytes:
        return self._TAG + bytes(b ^ 0x5A for b in secret)

    def unprotect(self, blob: bytes) -> bytes:
        if not blob.startswith(self._TAG):
            raise ValueError("fake protector: неверный блок")
        return bytes(b ^ 0x5A for b in blob[len(self._TAG):])
