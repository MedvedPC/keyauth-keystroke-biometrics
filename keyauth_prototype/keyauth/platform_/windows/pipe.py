r"""Канал «агент — служба» через именованный канал Windows.

Тонкий агент (keyauth.agent) перехватывает клавиатуру и отправляет службе
бинарные кадры KeyMsg (12 байт: версия, класс, флаги, резерв, t_ticks).
Канал — именованный канал `\\.\pipe\keyauth-station` (на Windows реализуется
через multiprocessing.connection, семейство AF_PIPE): служба слушает, агент
подключается и пишет кадры.

Аутентификация канала — общий ключ (authkey) из переменной окружения
KEYAUTH_PIPE_KEY или ключ стенда по умолчанию: посторонний процесс АРМ не
может незаметно подмешать кадры в канал службы. Защита от повтора и внедрения
кадров по содержанию — на стороне службы (квоты канала и признак injected).

Адрес канала — переменная KEYAUTH_PIPE (по умолчанию \\.\\pipe\\keyauth-station).
"""
from __future__ import annotations

import os
import threading
from typing import Callable, Optional

DEFAULT_PIPE_NAME = r"\\.\pipe\keyauth-station"
DEFAULT_AUTHKEY = b"keyauth-station-stand"


def pipe_name() -> str:
    """Адрес именованного канала: KEYAUTH_PIPE или значение по умолчанию."""
    return os.environ.get("KEYAUTH_PIPE", DEFAULT_PIPE_NAME)


def pipe_authkey() -> bytes:
    """Ключ канала: KEYAUTH_PIPE_KEY (строка) или ключ стенда по умолчанию."""
    raw = os.environ.get("KEYAUTH_PIPE_KEY", "")
    return raw.encode("utf-8") if raw else DEFAULT_AUTHKEY


class AgentPipeServer(threading.Thread):
    """Сервер канала в службе: принимает кадры агента и передаёт обработчику.

    Поток-демон: при остановке службы умирает вместе с процессом. Принимает
    последовательные подключения агента (перезапуск агента не ломает канал),
    каждое подключение читает кадры до закрытия соединения.
    """

    def __init__(self, on_frame: Callable[[bytes], None], *,
                 address: Optional[str] = None, authkey: Optional[bytes] = None,
                 on_error: Optional[Callable[[BaseException], None]] = None,
                 on_disconnect: Optional[Callable[[], None]] = None) -> None:
        super().__init__(name="keyauth-agent-pipe", daemon=True)
        self._on_frame = on_frame
        self._address = address or pipe_name()
        self._authkey = authkey if authkey is not None else pipe_authkey()
        self._on_error = on_error
        self._on_disconnect = on_disconnect
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def run(self) -> None:  # pragma: no cover — требует Windows
        from multiprocessing.connection import Listener
        listener = None
        try:
            listener = Listener(address=self._address, family="AF_PIPE",
                                authkey=self._authkey)
            while not self._stop.is_set():
                try:
                    conn = listener.accept()
                except (OSError, EOFError):
                    break
                try:
                    while not self._stop.is_set():
                        try:
                            frame = conn.recv_bytes()
                        except (EOFError, OSError):
                            break
                        try:
                            self._on_frame(frame)
                        except Exception as exc:  # noqa: BLE001 — кадр не должен ронять канал
                            if self._on_error is not None:
                                self._on_error(exc)
                finally:
                    conn.close()
                if not self._stop.is_set() and self._on_disconnect is not None:
                    try:
                        self._on_disconnect()
                    except Exception as exc:  # noqa: BLE001 — реакция не роняет канал
                        if self._on_error is not None:
                            self._on_error(exc)
        except Exception as exc:  # noqa: BLE001 — ошибку канала отдаём вызывающему
            if self._on_error is not None:
                self._on_error(exc)
        finally:
            if listener is not None:
                try:
                    listener.close()
                except OSError:
                    pass


class AgentPipeClient:
    """Клиент канала для тонкого агента."""

    def __init__(self, address: Optional[str] = None,
                 authkey: Optional[bytes] = None) -> None:
        self._address = address or pipe_name()
        self._authkey = authkey if authkey is not None else pipe_authkey()
        self._conn = None

    def connect(self) -> "AgentPipeClient":
        from multiprocessing.connection import Client
        self._conn = Client(address=self._address, family="AF_PIPE",
                            authkey=self._authkey)
        return self

    def send(self, frame: bytes) -> None:
        if self._conn is None:
            raise RuntimeError("канал не подключён")
        self._conn.send_bytes(frame)

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None
