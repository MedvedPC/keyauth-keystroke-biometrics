"""Обёртка службы Windows для цикла станции.

Служба запускает `run(stop_event)` и останавливается по команде SCM. Реальная
сборка `ServiceRuntime` (кэш, транспорт, шаблоны) выполняется в `run`; эта
обёртка отвечает только за жизненный цикл службы и статусы SCM.

Установка (от администратора):

    sc create keyauth-station binPath= "C:\\...\\python.exe -m keyauth.service.win_service" start= auto
    sc start keyauth-station
    sc stop keyauth-station
    sc delete keyauth-station

Служба должна работать от учётной записи LocalSystem, чтобы запускать экран
проверки от SYSTEM и открывать рабочий стол `keyauth_verify`.
"""
from __future__ import annotations

import ctypes
import os
import sys
import threading
import time
from ctypes import wintypes
from typing import Callable, Optional

from .runtime import ServiceRuntime

SERVICE_WIN32_OWN_PROCESS = 0x00000010
SERVICE_START_PENDING = 2
SERVICE_STOP_PENDING = 3
SERVICE_RUNNING = 4
SERVICE_STOPPED = 1
SERVICE_ACCEPT_STOP = 0x00000001
SERVICE_ACCEPT_SESSIONCHANGE = 0x00000080
SERVICE_CONTROL_STOP = 1
SERVICE_CONTROL_INTERROGATE = 4
SERVICE_CONTROL_SESSIONCHANGE = 0x0000000E
WTS_SESSION_LOGON = 0x00000005
NO_ERROR = 0
ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063

advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)


class SERVICE_STATUS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
    ]


class SERVICE_TABLE_ENTRYW(ctypes.Structure):
    _fields_ = [("lpServiceName", wintypes.LPWSTR),
                ("lpServiceProc", ctypes.c_void_p)]


SERVICE_MAIN_FUNCTIONW = ctypes.WINFUNCTYPE(None, wintypes.DWORD,
                                           ctypes.POINTER(wintypes.LPWSTR))
HANDLER_EX = ctypes.WINFUNCTYPE(wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                                wintypes.LPVOID, wintypes.LPVOID)

advapi32.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(SERVICE_TABLE_ENTRYW)]
advapi32.StartServiceCtrlDispatcherW.restype = wintypes.BOOL
advapi32.RegisterServiceCtrlHandlerExW.argtypes = [wintypes.LPCWSTR, HANDLER_EX,
                                                   wintypes.LPVOID]
advapi32.RegisterServiceCtrlHandlerExW.restype = wintypes.HANDLE
advapi32.SetServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(SERVICE_STATUS)]
advapi32.SetServiceStatus.restype = wintypes.BOOL


class ServiceFramework:
    def __init__(self, name: str, run: Callable[[threading.Event], None],
                 on_session_change: Optional[Callable[[int, int], None]] = None) -> None:
        self.name = name
        self._run = run
        self._on_session_change = on_session_change
        self._status_handle: Optional[wintypes.HANDLE] = None
        self._status = SERVICE_STATUS(
            SERVICE_WIN32_OWN_PROCESS, SERVICE_START_PENDING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SESSIONCHANGE,
            NO_ERROR, 0, 1, 3000)
        self._stop = threading.Event()
        self._main_proc = SERVICE_MAIN_FUNCTIONW(self._service_main)
        self._handler_proc = HANDLER_EX(self._handler)

    def _report(self, state: int, checkpoint: int = 0, wait_hint: int = 0,
                exit_code: int = NO_ERROR) -> None:
        self._status.dwCurrentState = state
        self._status.dwWin32ExitCode = exit_code
        self._status.dwCheckPoint = checkpoint
        self._status.dwWaitHint = wait_hint
        if self._status_handle:
            advapi32.SetServiceStatus(self._status_handle, ctypes.byref(self._status))

    def _service_main(self, argc: int, argv) -> None:
        self._status_handle = advapi32.RegisterServiceCtrlHandlerExW(
            self.name, self._handler_proc, None)
        if not self._status_handle:
            return
        self._report(SERVICE_START_PENDING, 1, 3000)
        try:
            self._report(SERVICE_RUNNING)
            self._run(self._stop)
        finally:
            self._report(SERVICE_STOPPED)

    def _handler(self, control: int, event_type: int, event_data, context) -> int:
        if control == SERVICE_CONTROL_STOP:
            self._report(SERVICE_STOP_PENDING, 1, 5000)
            self._stop.set()
        elif control == SERVICE_CONTROL_INTERROGATE:
            self._report(self._status.dwCurrentState)
        elif control == SERVICE_CONTROL_SESSIONCHANGE:
            # WTSSESSION_NOTIFICATION { DWORD cbSize; DWORD dwSessionId; }
            try:
                if event_data and self._on_session_change is not None:
                    data = ctypes.cast(event_data,
                                       ctypes.POINTER(wintypes.DWORD))
                    session_id = int(data[1])
                    self._on_session_change(int(event_type), session_id)
            except Exception:  # noqa: BLE001 — обработчик не должен ронять SCM
                pass
        return NO_ERROR

    def run_console(self) -> None:
        """Запуск цикла без SCM (для отладки на стенде)."""
        try:
            self._run(self._stop)
        finally:
            self._stop.set()

    def run(self) -> int:
        table = (SERVICE_TABLE_ENTRYW * 2)()
        table[0].lpServiceName = self.name
        table[0].lpServiceProc = ctypes.cast(self._main_proc, ctypes.c_void_p)
        # Массив передаётся как есть: ctypes сам приводит SERVICE_TABLE_ENTRYW*2
        # к POINTER(SERVICE_TABLE_ENTRYW) по объявленным argtypes.
        if not advapi32.StartServiceCtrlDispatcherW(table):
            return ctypes.get_last_error() or ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
        return NO_ERROR


def _status_line(runtime) -> str:
    """Строка состояния станции для журнала службы (обучение/наблюдатель)."""
    station = getattr(runtime, "station", None)
    if station is None:
        return ""
    training = getattr(station, "training", None)
    if training is not None:
        return (f"обучение непрерывного режима: окон {training.collected} "
                f"(завершено: {training.complete})")
    confidence = getattr(station, "confidence", None)
    conf = "" if confidence is None else f", уверенность {float(confidence):.2f}"
    return ("непрерывный режим: наблюдатель активен"
            f"{conf}, заблокирована: {bool(getattr(station, 'blocked', False))}")


def run_runtime(runtime: ServiceRuntime, stop: threading.Event,
                interval_s: float = 30.0, log=None) -> None:
    """Цикл службы: старт, периодический tick, завершение сеанса по stop."""
    result = runtime.start()
    if log is not None:
        try:
            log(f"старт: режим {result.mode} ({result.reason})")
            line = _status_line(runtime)
            if line:
                log(line)
        except Exception:  # noqa: BLE001 — журнал не должен ронять цикл
            pass
    try:
        while not stop.is_set():
            changed = runtime.tick()
            if changed and log is not None:
                try:
                    log("обновление политики/шаблонов: координатор пересоздан")
                except Exception:  # noqa: BLE001
                    pass
            if log is not None:
                try:
                    line = _status_line(runtime)
                    if line:
                        log(line)
                except Exception:  # noqa: BLE001
                    pass
            stop.wait(interval_s)
    finally:
        runtime.end_session()


_LOG_PATH = ""


def _log(message: str) -> None:
    """Файл журнала службы: _LOG_PATH, KEYAUTH_SERVICE_LOG или service.log в каталоге данных."""
    path = _LOG_PATH or os.environ.get("KEYAUTH_SERVICE_LOG") or ""
    if not path:
        data_dir = os.environ.get("KEYAUTH_DATA_DIR", "")
        if not data_dir:
            return
        path = os.path.join(data_dir, "service.log")
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}\n")
    except OSError:
        pass


def _handle_session_event(runtime, event_type: int, session_id: int) -> None:
    if event_type != WTS_SESSION_LOGON:
        return
    _log(f"вход в сеанс {session_id}: экран проверки")
    try:
        runtime.on_session_logon(session_id)
    except Exception as exc:  # noqa: BLE001 — причина остаётся в журнале
        _log(f"вход в сеанс {session_id}: ошибка проверки "
             f"{type(exc).__name__}: {exc}")


def build_service_run(params):
    """Возвращает (run, on_session_change).

    run(stop) собирает зависимости, открывает канал агента и крутит цикл
    службы; on_session_change(event_type, session_id) вызывается из
    обработчика SCM при событии сеанса (вход) и ставит задачу в очередь —
    экран проверки показывает отдельный поток.
    """
    import queue
    from ..platform_.windows.pipe import AgentPipeServer
    from .assembly import build_runtime

    global _LOG_PATH
    try:
        os.makedirs(params.data_dir, exist_ok=True)
        _LOG_PATH = os.path.join(params.data_dir, "service.log")
    except OSError:
        pass
    events: "queue.Queue[tuple[int, int]]" = queue.Queue()

    def on_session_change(event_type: int, session_id: int) -> None:
        events.put((int(event_type), int(session_id)))

    def run(stop: threading.Event) -> None:
        _log(f"служба запускается: sid={params.user_sid} station={params.station_id}")
        try:
            runtime = build_runtime(params, log=_log)
        except Exception as exc:  # noqa: BLE001 — ошибка сборки видна в журнале
            _log(f"ошибка сборки зависимостей: {type(exc).__name__}: {exc}")
            raise

        def on_agent_disconnect() -> None:
            _log("канал агента: соединение закрыто (агент завершён)")
            try:
                runtime.on_agent_exit()
            except Exception as exc:  # noqa: BLE001 — причина остаётся в журнале
                _log(f"реакция на завершение агента: {type(exc).__name__}: {exc}")

        pipe = AgentPipeServer(
            lambda frame: runtime.on_agent_frames([frame]),
            on_error=lambda exc: _log(f"канал агента: {type(exc).__name__}: {exc}"),
            on_disconnect=on_agent_disconnect)
        pipe.start()
        _log("канал агента открыт")

        def session_worker() -> None:
            while not stop.is_set():
                try:
                    event_type, session_id = events.get(timeout=0.5)
                except queue.Empty:
                    continue
                _handle_session_event(runtime, event_type, session_id)

        threading.Thread(target=session_worker, name="keyauth-session-events",
                         daemon=True).start()
        try:
            run_runtime(runtime, stop, interval_s=float(
                os.environ.get("KEYAUTH_TICK_S", "30")), log=_log)
            _log("служба остановлена штатно")
        except Exception as exc:  # noqa: BLE001 — причина остаётся в журнале
            _log(f"ошибка цикла службы: {type(exc).__name__}: {exc}")
            raise
        finally:
            pipe.stop()
    return run, on_session_change


def main(argv: Optional[list[str]] = None) -> int:
    """Точка входа службы: собирает зависимости и запускает цикл под SCM.

    Аргументы станции (--config, --data-dir, --sid, --station-id) задаются в
    `binPath` службы или в окружении (KEYAUTH_STATION_CONFIG и др.).
    Флаг `--console` запускает цикл без SCM (отладка на стенде).
    """
    args = list(sys.argv[1:] if argv is None else argv)
    console = "--console" in args

    from .assembly import StationParams
    params = StationParams.from_args([a for a in args if a != "--console"])
    run, on_session_change = build_service_run(params)
    framework = ServiceFramework("keyauth-station", run,
                                 on_session_change=on_session_change)
    if console:
        framework.run_console()
        return 0
    return framework.run()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
