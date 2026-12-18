"""Тонкий агент рабочей станции.

Единственная задача — перехват клавиатуры и передача службе класса клавиши,
направления и отметки времени. Агент не принимает решений, не видит шаблонов,
не рисует экран проверки и не получает пароль. Код клавиши отображается в
класс ещё в обработчике хука (слой приватности 1); наружу идёт сообщение
protocol.KeyMsg без кода клавиши.

Хук отдаёт KeyEvent с отметкой t в сырых тиках QueryPerformanceCounter
(на стороне агента t — это тики; службе они передаются как есть и переводятся
в секунды по частоте часов). Отправкой кадров занимается транспорт канала
(именованный канал реализуется в платформенном слое); здесь он абстрагирован
функцией send.
"""
from __future__ import annotations

from typing import Callable

from ..events import KeyEvent
from ..platform_.interface import KeyboardHook
from ..protocol.messages import KeyMsg


class ThinAgent:
    def __init__(self, hook: KeyboardHook, send: Callable[[bytes], None]) -> None:
        self._hook = hook
        self._send = send

    def start(self) -> None:
        self._hook.start(self._on_event)

    def stop(self) -> None:
        self._hook.stop()

    def _on_event(self, event: KeyEvent) -> None:
        msg = KeyMsg(
            class_id=int(event.key_class),
            is_down=event.is_down,
            injected=event.injected,
            t_ticks=int(event.t),       # на стороне агента event.t — тики QPC
        )
        self._send(msg.pack())
