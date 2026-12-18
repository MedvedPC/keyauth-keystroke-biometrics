"""Сообщения канала агент–служба.

Двоичный фиксированный формат. Поля кода клавиши нет — передаётся только класс
клавиши (слой приватности 1). Пароль и тайминги пароля по этому каналу не идут
(они передаются по каналу экран проверки–служба). Служба отвергает сообщения
с классом вне диапазона и применяет квоты по частоте и размеру (см. Policy).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from ..keyclasses import CLASS_COUNT

# version(1) | class_id(1) | flags(1) | reserved(1) | t_ticks(uint64)
_FMT = "<BBBBQ"
MSG_SIZE = struct.calcsize(_FMT)   # 12 байт
PROTO_VERSION = 1

_FLAG_DOWN = 0x01
_FLAG_INJECTED = 0x02


@dataclass(frozen=True, slots=True)
class KeyMsg:
    class_id: int
    is_down: bool
    injected: bool
    t_ticks: int       # сырые тики QueryPerformanceCounter

    def pack(self) -> bytes:
        flags = (_FLAG_DOWN if self.is_down else 0) | (_FLAG_INJECTED if self.injected else 0)
        return struct.pack(_FMT, PROTO_VERSION, self.class_id, flags, 0, self.t_ticks)

    @classmethod
    def unpack(cls, data: bytes) -> "KeyMsg":
        if len(data) != MSG_SIZE:
            raise ValueError(f"bad message size {len(data)} != {MSG_SIZE}")
        ver, class_id, flags, _reserved, t_ticks = struct.unpack(_FMT, data)
        if ver != PROTO_VERSION:
            raise ValueError(f"unsupported protocol version {ver}")
        if not 0 <= class_id < CLASS_COUNT:
            raise ValueError(f"class_id out of range: {class_id}")
        return cls(
            class_id=class_id,
            is_down=bool(flags & _FLAG_DOWN),
            injected=bool(flags & _FLAG_INJECTED),
            t_ticks=t_ticks,
        )
