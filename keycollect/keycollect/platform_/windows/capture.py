"""Захват клавиатуры собственного окна: подклассирование оконной процедуры.

Интерфейс программы — tkinter, но tkinter не передаёт скан-код, признак
расширенной клавиши и бит автоповтора. Поэтому оконная процедура поля ввода
(и его родительских окон до окна верхнего уровня — у Tk клавиатурные
сообщения может получать окно-обёртка) заменяется своей
(SetWindowLongPtrW, GWLP_WNDPROC). В ней:
1) берётся отметка QueryPerformanceCounter;
2) WM_KEYDOWN/WM_KEYUP/WM_SYSKEY*/WM_CHAR разбираются (msgdecode) и
   передаются в запись, только пока поле ввода в фокусе Tk (по событиям
   <FocusIn>/<FocusOut>; клавиатурные сообщения Tk на Windows может получать
   окно-обёртка верхнего уровня, а не окно самого поля);
3) сообщение передаётся исходной процедуре Tk (CallWindowProcW), поэтому
   поле ввода работает как обычно.

Это не хук: другие окна и процессы не затрагиваются, события вне окна
программы не видны. Сообщения, пришедшие дважды по цепочке окон, отсекаются
сравнением (сообщение, wParam, lParam, GetMessageTime) с предыдущим.

НЕ ПРОВЕРЕНО на целевой ОС: работоспособность проверяется командой
`python -m keycollect selftest`; при отказе — capture_method = "tk".
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes

from ...msgdecode import CHAR_MESSAGES, KEY_DOWN_MESSAGES, KEY_UP_MESSAGES, WM_INPUTLANGCHANGE, decode_key_message
from ..interface import HighResClock, KeyCallback, KeySource, LayoutCallback
from ._winbase import ensure_windows

GWLP_WNDPROC = -4
GA_ROOT = 2
_LRESULT = ctypes.c_ssize_t
_FUNCTYPE = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)   # CFUNCTYPE — для тестов вне Windows
_WNDPROC = _FUNCTYPE(_LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
_KEY_MESSAGES = KEY_DOWN_MESSAGES | KEY_UP_MESSAGES | CHAR_MESSAGES


class WindowsSubclassKeySource(KeySource):
    """Источник событий клавиатуры поля ввода через подклассирование окна."""
    method = "subclass"

    def __init__(self, clock: HighResClock) -> None:
        ensure_windows()
        self._clock = clock
        u = ctypes.windll.user32
        self._u = u
        setter = getattr(u, "SetWindowLongPtrW", None) or u.SetWindowLongW
        getter = getattr(u, "GetWindowLongPtrW", None) or u.GetWindowLongW
        setter.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
        setter.restype = ctypes.c_void_p
        getter.argtypes = [wintypes.HWND, ctypes.c_int]
        getter.restype = ctypes.c_void_p
        self._set, self._get = setter, getter
        u.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT,
                                      wintypes.WPARAM, wintypes.LPARAM]
        u.CallWindowProcW.restype = _LRESULT
        u.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                     wintypes.LPARAM]
        u.DefWindowProcW.restype = _LRESULT
        u.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
        u.GetAncestor.restype = wintypes.HWND
        u.GetParent.argtypes = [wintypes.HWND]
        u.GetParent.restype = wintypes.HWND
        u.GetMessageTime.restype = wintypes.LONG
        self._qpc = ctypes.windll.kernel32.QueryPerformanceCounter
        self._qpc_value = ctypes.c_int64()
        self._proc = _WNDPROC(self._wndproc)
        self._proc_ptr = ctypes.cast(self._proc, ctypes.c_void_p).value
        self._orig: dict[int, int] = {}
        self._cb: KeyCallback | None = None
        self._layout_cb: LayoutCallback | None = None
        self._focused = False
        self._last: tuple[int, int, int, int] | None = None
        self._widget = None
        self._bind_ids: list[tuple[str, str]] = []
        #: число исключений в обработчике (без содержимого событий)
        self.errors = 0
        #: число принятых клавиатурных сообщений (для самопроверки)
        self.messages_seen = 0

    def attach(self, widget: object, on_event: KeyCallback,
               on_layout: LayoutCallback | None = None) -> None:
        if self._orig:
            raise RuntimeError("источник уже подключён")
        widget.update_idletasks()                      # окно должно существовать
        hwnd = int(widget.winfo_id())
        root = self._u.GetAncestor(hwnd, GA_ROOT) or hwnd
        chain = [hwnd]
        h = hwnd
        while h and h != root and len(chain) < 16:
            h = self._u.GetParent(h)
            if h:
                chain.append(int(h))
        if int(root) not in chain:
            chain.append(int(root))
        self._cb, self._layout_cb, self._widget = on_event, on_layout, widget
        for h in chain:
            old = self._set(h, GWLP_WNDPROC, self._proc_ptr)
            if not old:
                self.detach()
                raise ctypes.WinError()
            self._orig[h] = int(old)
        self._bind_ids = [
            ("<FocusIn>", widget.bind("<FocusIn>", self._on_focus_in, add="+")),
            ("<FocusOut>", widget.bind("<FocusOut>", self._on_focus_out, add="+")),
        ]
        # Интерфейс ставит фокус в поле ввода до подключения источника; дальше
        # состояние ведётся по событиям <FocusIn>/<FocusOut> поля ввода.
        self._focused = True

    def detach(self) -> None:
        for h, old in reversed(list(self._orig.items())):
            if self._get(h, GWLP_WNDPROC) == self._proc_ptr:
                self._set(h, GWLP_WNDPROC, old)
        self._orig.clear()
        if self._widget is not None:
            for seq, bid in self._bind_ids:
                try:
                    self._widget.unbind(seq, bid)
                except Exception:   # виджет уже уничтожен — привязки сняты вместе с ним
                    self.errors += 1
        self._bind_ids = []
        self._cb = self._layout_cb = self._widget = None
        self._focused = False

    def _on_focus_in(self, _event=None) -> None:
        self._focused = True

    def _on_focus_out(self, _event=None) -> None:
        self._focused = False

    def _wndproc(self, hwnd, msg, wparam, lparam):
        self._qpc(ctypes.byref(self._qpc_value))
        t_ticks = int(self._qpc_value.value)
        orig = self._orig.get(int(hwnd or 0))
        try:
            if msg in _KEY_MESSAGES and self._focused and self._cb is not None:
                key = (int(msg), int(wparam), int(lparam) & 0xFFFFFFFF,
                       int(self._u.GetMessageTime()))
                if key != self._last:
                    self._last = key
                    ev = decode_key_message(msg, wparam, lparam, t_ticks)
                    if ev is not None:
                        self.messages_seen += 1
                        self._cb(ev)
            elif msg == WM_INPUTLANGCHANGE and self._layout_cb is not None:
                self._layout_cb(int(lparam) & 0xFFFF)
        except Exception:      # исключение не должно ломать окно; содержимое не логируем
            self.errors += 1
        if orig is None:
            return self._u.DefWindowProcW(hwnd, msg, wparam, lparam)
        return self._u.CallWindowProcW(orig, hwnd, msg, wparam, lparam)
