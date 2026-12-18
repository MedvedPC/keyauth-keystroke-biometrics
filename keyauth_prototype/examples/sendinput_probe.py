"""Проверка доставки SendInput на экран отдельного рабочего стола.

Запускать вручную. Сеанс переключается на `keyauth_verify`, затем отдельный
поток пытается «напечатать» пароль через `SendInput`. Если экран принимает
такой ввод, это находка для главы 3; если нет — защита подтверждена.
"""
from __future__ import annotations

import ctypes
import threading
import time
from ctypes import wintypes

from keyauth.platform_.windows.screen_protocol import ScreenDecision, ScreenResponse
from keyauth.platform_.windows.screen_session import DesktopScreenSession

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
    user32.SendInput(len(inputs), arr, ctypes.sizeof(INPUT))


def type_text(text: str) -> None:
    for ch in text:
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


def verifier(resp: ScreenResponse) -> ScreenDecision:
    print(f"[sendinput] получено символов: {len(resp.password)}, "
          f"таймингов: {len(resp.key_times)}, injected={resp.injected}", flush=True)
    if resp.injected:
        return ScreenDecision(False, "Обнаружен программный ввод.")
    ok = resp.password == "test-password"
    return ScreenDecision(ok, "Принято." if ok else "Отклонено.")


def main() -> int:
    import sys
    from pathlib import Path
    pyw = Path(sys.executable).with_name("pythonw.exe")
    worker = [str(pyw if pyw.exists() else Path(sys.executable)),
              "examples/sendinput_worker.py"]
    result = DesktopScreenSession(system=False, timeout_s=30,
                                  extra_command=worker).run("demo", verifier)
    print("решение:", result.decision, "уходов:", result.leaves,
          "время, с:", round(result.elapsed_s, 1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
