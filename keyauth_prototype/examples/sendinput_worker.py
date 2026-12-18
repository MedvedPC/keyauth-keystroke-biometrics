"""Вредоносный ввод на рабочем столе экрана: SendInput через 6 секунд.

Запускается тестом на том же рабочем столе `keyauth_verify`, что и экран.
Служит для проверки, распознаёт ли экран LLKHF_INJECTED.
"""
from __future__ import annotations

import ctypes
import os
import time
from ctypes import wintypes
from pathlib import Path

Path(__file__).resolve().with_name("worker_started.txt").write_text("start\n", encoding="utf-8")

user32 = ctypes.WinDLL("user32", use_last_error=True)
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
VK_SHIFT = 0x10


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [("dx", wintypes.LONG), ("dy", wintypes.LONG),
                ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.POINTER(ctypes.c_ulong))]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD),
                ("wParamH", wintypes.WORD)]


class INPUT(ctypes.Structure):
    class _U(ctypes.Union):
        _fields_ = [("mi", MOUSEINPUT), ("ki", KEYBDINPUT), ("hi", HARDWAREINPUT)]
    _anonymous_ = ("u",)
    _fields_ = [("type", wintypes.DWORD), ("u", _U)]


user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
user32.VkKeyScanW.argtypes = [wintypes.WCHAR]
user32.VkKeyScanW.restype = ctypes.c_short
user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
user32.FindWindowW.restype = wintypes.HWND
user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
user32.mouse_event.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                               wintypes.DWORD, ctypes.c_void_p]


def _send(vk: int, up: bool = False, shift: bool = False) -> None:
    inputs = []
    if shift:
        inputs.append(INPUT(type=INPUT_KEYBOARD,
                            u=INPUT._U(ki=KEYBDINPUT(VK_SHIFT, 0, 0, 0, None))))
    flags = KEYEVENTF_KEYUP if up else 0
    inputs.append(INPUT(type=INPUT_KEYBOARD,
                        u=INPUT._U(ki=KEYBDINPUT(vk, 0, flags, 0, None))))
    if shift:
        inputs.append(INPUT(type=INPUT_KEYBOARD,
                            u=INPUT._U(ki=KEYBDINPUT(VK_SHIFT, 0, KEYEVENTF_KEYUP, 0, None))))
    arr = (INPUT * len(inputs))(*inputs)
    n = user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))
    if n != len(inputs):
        _log(f"SendInput failed: {n}/{len(inputs)} err={ctypes.get_last_error()}")


def _log(text: str) -> None:
    path = os.environ.get("KEYAUTH_WORKER_LOG")
    if path:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except OSError:
            pass


def main() -> int:
    _log("worker start")
    time.sleep(6)
    _log("worker send")
    hwnd = user32.FindWindowW(None, "keyauth — проверка")
    _log(f"hwnd {hwnd}")
    if hwnd:
        user32.SetForegroundWindow(hwnd)
        time.sleep(0.4)
        rect = wintypes.RECT()
        fg = user32.GetForegroundWindow()
        _log(f"foreground {fg} target {hwnd}")
        if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
            x = (rect.left + rect.right) // 2
            y = rect.top + 120
            user32.SetCursorPos(x, y)
            user32.mouse_event(0x0002, 0, 0, 0, None)  # LEFTDOWN
            user32.mouse_event(0x0004, 0, 0, 0, None)  # LEFTUP
            time.sleep(0.3)
    for ch in "test-password":
        code = user32.VkKeyScanW(ch)
        if code == -1:
            continue
        vk = code & 0xFF
        shift = bool(code >> 8 & 1)
        _send(vk, shift=shift)
        time.sleep(0.02)
        _send(vk, up=True, shift=shift)
        time.sleep(0.02)
    _send(0x0D)
    time.sleep(0.02)
    _send(0x0D, up=True)
    _log("worker done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
