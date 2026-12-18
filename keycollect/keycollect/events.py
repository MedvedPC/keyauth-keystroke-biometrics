"""События записи: клавиши окна, символы, служебные отметки.

В отличие от keyauth.events.KeyEvent здесь хранится код клавиши:
инструмент сбора записывает виртуальный код, скан-код, признак расширенной
клавиши и автоповтор на основании согласия участника (порядок исследования,
project_context.md). Эти данные не логируются (правила
.semgrep/keycollect-privacy.yml) и пишутся только в шифрованное хранилище.

Отметка времени t_ticks — тики QueryPerformanceCounter, взятые в оконной
процедуре в момент обработки сообщения; частота хранится в заголовке записи.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Union

MAX_TICKS = (1 << 63) - 1
MAX_MARK_TEXT = 100_000


@dataclass(frozen=True, slots=True)
class RawKeyEvent:
    """Нажатие или отпускание клавиши в окне программы."""
    is_down: bool
    vk: int          # виртуальный код (wParam WM_KEYDOWN/WM_KEYUP)
    scan: int        # скан-код, биты 16..23 lParam
    extended: bool   # бит 24 lParam
    repeat: bool     # бит 30 lParam у нажатия: клавиша уже была нажата (автоповтор)
    t_ticks: int


@dataclass(frozen=True, slots=True)
class CharEvent:
    """Символ WM_CHAR (кодовая единица UTF-16), следующий за нажатием."""
    codepoint: int
    t_ticks: int


class Mark(str, Enum):
    """Служебные отметки задания."""
    TASK_START = "task_start"
    TASK_END = "task_end"
    PARAGRAPH_START = "par_start"   # value: номер абзаца
    PARAGRAPH_END = "par_end"       # value: номер абзаца
    TEXT = "text"                   # value: {"par": i, "text": набранный текст}
    PASSAGE_SHOWN = "passage_shown"
    PASSAGE_HIDDEN = "passage_hidden"
    TIME_UP = "time_up"
    FINISH_REQUESTED = "finish_requested"   # кнопка досрочного завершения пересказа
    FOCUS_LOST = "focus_lost"
    FOCUS_GAINED = "focus_gained"
    LAYOUT = "layout"               # value: идентификатор языка раскладки
    RESUME = "resume"               # value: номер сегмента
    PROGRESS = "progress"           # value: {"active_ms", "par", "phase"}
    LIMIT = "limit"                 # превышен лимит событий задания


@dataclass(frozen=True, slots=True)
class Marker:
    name: Mark
    t_ticks: int
    value: object = None


Item = Union[RawKeyEvent, CharEvent, Marker]


def _int(v: object, lo: int, hi: int, what: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(f"запись: неверное поле {what}")
    return v


def _bool01(v: object, what: str) -> bool:
    if v not in (0, 1) or isinstance(v, bool):
        raise ValueError(f"запись: неверный флаг {what}")
    return v == 1


def _check_value(name: Mark, value: object) -> object:
    if name in (Mark.PARAGRAPH_START, Mark.PARAGRAPH_END, Mark.RESUME):
        return _int(value, 0, 1000, "value")
    if name is Mark.LAYOUT:
        return _int(value, 0, 0xFFFF, "value")
    if name is Mark.TEXT:
        if not isinstance(value, dict) or set(value) != {"par", "text"}:
            raise ValueError("запись: неверная отметка text")
        _int(value["par"], 0, 1000, "par")
        if not isinstance(value["text"], str) or len(value["text"]) > MAX_MARK_TEXT:
            raise ValueError("запись: неверная отметка text")
        return value
    if name is Mark.PROGRESS:
        if not isinstance(value, dict) or set(value) != {"active_ms", "par", "phase"}:
            raise ValueError("запись: неверная отметка progress")
        _int(value["active_ms"], 0, 10**9, "active_ms")
        _int(value["par"], 0, 1000, "par")
        if not isinstance(value["phase"], str) or len(value["phase"]) > 16:
            raise ValueError("запись: неверная отметка progress")
        return value
    if value is not None:
        raise ValueError("запись: у отметки не должно быть значения")
    return None


def encode_item(item: Item) -> list:
    """Компактное представление для записи в шифрованный блок."""
    if isinstance(item, RawKeyEvent):
        return ["d" if item.is_down else "u", item.vk, item.scan,
                int(item.extended), int(item.repeat), item.t_ticks]
    if isinstance(item, CharEvent):
        return ["c", item.codepoint, item.t_ticks]
    if isinstance(item, Marker):
        return ["m", item.name.value, item.t_ticks, item.value]
    raise TypeError("неизвестный тип элемента записи")


def decode_item(raw: object) -> Item:
    """Разбирает элемент записи с проверкой типов и диапазонов.

    Raises:
        ValueError: при неверной структуре.
    """
    if not isinstance(raw, list) or not raw:
        raise ValueError("запись: элемент должен быть списком")
    tag = raw[0]
    if tag in ("d", "u"):
        if len(raw) != 6:
            raise ValueError("запись: неверная длина события клавиши")
        return RawKeyEvent(
            is_down=tag == "d",
            vk=_int(raw[1], 0, 255, "vk"),
            scan=_int(raw[2], 0, 255, "scan"),
            extended=_bool01(raw[3], "extended"),
            repeat=_bool01(raw[4], "repeat"),
            t_ticks=_int(raw[5], 0, MAX_TICKS, "t"),
        )
    if tag == "c":
        if len(raw) != 3:
            raise ValueError("запись: неверная длина символа")
        return CharEvent(_int(raw[1], 0, 0xFFFF, "codepoint"), _int(raw[2], 0, MAX_TICKS, "t"))
    if tag == "m":
        if len(raw) != 4:
            raise ValueError("запись: неверная длина отметки")
        try:
            name = Mark(raw[1])
        except ValueError as exc:
            raise ValueError("запись: неизвестная отметка") from exc
        return Marker(name, _int(raw[2], 0, MAX_TICKS, "t"), _check_value(name, raw[3]))
    raise ValueError("запись: неизвестный тип элемента")
