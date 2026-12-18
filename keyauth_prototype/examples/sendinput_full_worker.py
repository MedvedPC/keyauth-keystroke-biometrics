"""Программный ввод полной строки пароля на рабочий стол экрана (SendInput).

Запускается на том же рабочем столе `keyauth_verify`, что и экран проверки,
отдельным процессом. Ждёт появления окна экрана, ставит его в фокус,
«печатает» пароль через SendInput (нажатие/отпускание каждого символа с
паузой) и нажимает Enter. Ввод помечается Windows флагом LLKHF_INJECTED —
экран обязан его распознать и отклонить. Строка пароля не журналируется.

Запуск (обвязка стенда передаёт аргументы):

    python sendinput_full_worker.py --password <строка> --log <файл>
"""
from __future__ import annotations

import argparse
import ctypes
import time
from ctypes import wintypes

user32 = ctypes.WinDLL("user32", use_last_error=True)
INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
VK_SHIFT = 0x10
TITLE = "keyauth — проверка"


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
user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
user32.SetForegroundWindow.argtypes = [wintypes.HWND]
user32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
user32.mouse_event.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                               wintypes.DWORD, ctypes.c_void_p]

_LOG_PATH = ""


def _log(text: str) -> None:
    if not _LOG_PATH:
        return
    try:
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%H:%M:%S')} {text}\n")
    except OSError:
        pass


def _send(vk: int, up: bool = False, shift: bool = False) -> bool:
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
    return n == len(inputs)


def _wait_window(wait_s: float) -> int:
    deadline = time.time() + wait_s
    while time.time() < deadline:
        hwnd = user32.FindWindowW(None, TITLE)
        if hwnd:
            return int(hwnd)
        time.sleep(0.2)
    return 0


def _focus(hwnd: int) -> None:
    user32.ShowWindow(hwnd, 5)
    user32.SetForegroundWindow(hwnd)
    time.sleep(0.3)
    rect = wintypes.RECT()
    if user32.GetWindowRect(hwnd, ctypes.byref(rect)):
        x = (rect.left + rect.right) // 2
        y = rect.top + 120
        user32.SetCursorPos(x, y)
        user32.mouse_event(0x0002, 0, 0, 0, None)  # LEFTDOWN
        user32.mouse_event(0x0004, 0, 0, 0, None)  # LEFTUP
        time.sleep(0.3)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sendinput_full_worker")
    parser.add_argument("--password", required=True)
    parser.add_argument("--log", default="")
    parser.add_argument("--wait-s", type=float, default=180.0)
    parser.add_argument("--hold-ms", type=float, default=45.0)
    parser.add_argument("--flight-ms", type=float, default=70.0)
    args = parser.parse_args(argv)
    global _LOG_PATH
    _LOG_PATH = args.log
    _log("worker start: ожидание окна экрана")
    hwnd = _wait_window(args.wait_s)
    _log(f"okno naydeno: hwnd={hwnd}")
    if not hwnd:
        return 1
    _focus(hwnd)
    sent = 0
    for ch in args.password:
        code = user32.VkKeyScanW(ch)
        if code == -1:
            continue
        vk = code & 0xFF
        shift = bool(code >> 8 & 1)
        _send(vk, shift=shift)
        time.sleep(args.hold_ms / 1000.0)
        _send(vk, up=True, shift=shift)
        sent += 1
        time.sleep(args.flight_ms / 1000.0)
    _send(0x0D)
    time.sleep(0.05)
    _send(0x0D, up=True)
    _log(f"otpravleno simvolov: {sent} + Enter (SendInput)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
