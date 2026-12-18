"""Синтетические события клавиатуры окна для тестов (русская раскладка ЙЦУКЕН).

Для каждого символа подбираются виртуальный код и скан-код физической
клавиши, как их передаёт Windows в WM_KEYDOWN/WM_KEYUP при раскладке
ЙЦУКЕН; заглавные буквы и часть знаков набираются с Shift.
"""
from __future__ import annotations

import random

from keycollect.events import CharEvent, RawKeyEvent

_ROWS = [
    ("йцукенгшщзхъ", [0x51, 0x57, 0x45, 0x52, 0x54, 0x59, 0x55, 0x49, 0x4F, 0x50, 0xDB, 0xDD], 0x10),
    ("фывапролджэ", [0x41, 0x53, 0x44, 0x46, 0x47, 0x48, 0x4A, 0x4B, 0x4C, 0xBA, 0xDE], 0x1E),
    ("ячсмитьбю", [0x5A, 0x58, 0x43, 0x56, 0x42, 0x4E, 0x4D, 0xBC, 0xBE], 0x2C),
]
KEYS: dict[str, tuple[int, int, bool]] = {}
for letters, vks, scan0 in _ROWS:
    for i, ch in enumerate(letters):
        KEYS[ch] = (vks[i], scan0 + i, False)
        KEYS[ch.upper()] = (vks[i], scan0 + i, True)
for d in range(10):
    ch = str(d)
    KEYS[ch] = (0x30 + d, 0x0B if d == 0 else 0x01 + d, False)
KEYS.update({
    " ": (0x20, 0x39, False), ".": (0xBF, 0x35, False), ",": (0xBF, 0x35, True),
    "-": (0xBD, 0x0C, False), "!": (0x31, 0x02, True), ";": (0x34, 0x05, True),
    ":": (0x36, 0x07, True), "?": (0x37, 0x08, True), "(": (0x39, 0x0A, True),
    ")": (0x30, 0x0B, True), "\r": (0x0D, 0x1C, False), "\b": (0x08, 0x0E, False),
})
SHIFT = (0x10, 0x2A)


def type_text(text: str, start: int, freq: int = 10_000_000, seed: int = 1,
              mean_dd: float = 0.18, mean_hold: float = 0.09) -> tuple[list, int]:
    """События набора строки: (список RawKeyEvent/CharEvent, тики после набора)."""
    rng = random.Random(seed)
    t = start
    out: list = []

    def ticks(sec: float) -> int:
        return int(sec * freq)

    for ch in text:
        vk, scan, shift = KEYS[ch]
        if shift:
            out.append(RawKeyEvent(True, SHIFT[0], SHIFT[1], False, False, t))
            t += ticks(0.05)
        down = t
        out.append(RawKeyEvent(True, vk, scan, False, False, down))
        if ch not in ("\b",):
            out.append(CharEvent(ord(ch), down))
        hold = max(0.02, rng.gauss(mean_hold, 0.02))
        out.append(RawKeyEvent(False, vk, scan, False, False, down + ticks(hold)))
        if shift:
            out.append(RawKeyEvent(False, SHIFT[0], SHIFT[1], False, False, down + ticks(hold + 0.02)))
        t = down + ticks(max(0.05, rng.gauss(mean_dd, 0.04)))
    return out, t


def autorepeat(vk: int, scan: int, start: int, repeats: int, freq: int = 10_000_000) -> list:
    """Удержание клавиши с автоповтором: нажатие, повторы, одно отпускание."""
    out = [RawKeyEvent(True, vk, scan, False, False, start)]
    t = start + int(0.5 * freq)
    for _ in range(repeats):
        out.append(RawKeyEvent(True, vk, scan, False, True, t))
        t += int(0.033 * freq)
    out.append(RawKeyEvent(False, vk, scan, False, False, t))
    return out
