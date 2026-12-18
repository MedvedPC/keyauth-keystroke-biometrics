"""Рабочий стол экрана проверки: создание, переключение, сторож.

Полная 3б: отдельный рабочий стол `keyauth_verify` с доступом только для
SYSTEM, запуск процесса экрана в этом рабочем столе и возврат при уходе.
На стенде без прав администратора доступен безопасный режим: рабочий стол
создаётся с обычной DACL текущего пользователя, процесс запускается от него же.

Все функции — тонкая обёртка над WinAPI; проверяются на целевой ОС.
"""
from __future__ import annotations

import ctypes
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass
from typing import Optional

from ._winbase import ensure_windows

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

GENERIC_ALL = 0x10000000
DESKTOP_READOBJECTS = 0x0001
DESKTOP_CREATEWINDOW = 0x0002
DESKTOP_SWITCHDESKTOP = 0x0100
UOI_NAME = 2
CREATE_UNICODE_ENVIRONMENT = 0x00000400
PROCESS_QUERY_INFORMATION = 0x0400
TOKEN_ASSIGN_PRIMARY = 0x0001
TOKEN_DUPLICATE = 0x0002
TOKEN_QUERY = 0x0008
MAXIMUM_ALLOWED = 0x02000000
SECURITY_IMPERSONATION = 2
TOKEN_PRIMARY = 1
TOKEN_SESSION_ID = 12
TOKEN_ADJUST_PRIVILEGES = 0x0020
SE_PRIVILEGE_ENABLED = 0x00000002
EVENT_SYSTEM_DESKTOPSWITCH = 0x0020
WINEVENT_OUTOFCONTEXT = 0x0000
WM_QUIT = 0x0012
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value


class DesktopError(OSError):
    """Ошибка создания/переключения рабочего стола."""


class STARTUPINFO(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wintypes.DWORD),
                ("Privileges", LUID_AND_ATTRIBUTES * 1)]


class POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class MSG(ctypes.Structure):
    _fields_ = [("hwnd", wintypes.HWND), ("message", wintypes.UINT),
                ("wParam", wintypes.WPARAM), ("lParam", wintypes.LPARAM),
                ("time", wintypes.DWORD), ("pt", POINT),
                ("lPrivate", wintypes.DWORD)]


WINEVENTPROC = ctypes.WINFUNCTYPE(None, wintypes.HANDLE, wintypes.DWORD,
                                  wintypes.HWND, wintypes.LONG, wintypes.LONG,
                                  wintypes.DWORD, wintypes.DWORD)


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


user32.CreateDesktopW.restype = wintypes.HANDLE
user32.CreateDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID,
                                  wintypes.DWORD, wintypes.DWORD,
                                  ctypes.POINTER(SECURITY_ATTRIBUTES)]
user32.OpenDesktopW.restype = wintypes.HANDLE
user32.OpenDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL,
                                wintypes.DWORD]
user32.OpenInputDesktop.restype = wintypes.HANDLE
user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
user32.SwitchDesktop.argtypes = [wintypes.HANDLE]
user32.CloseDesktop.argtypes = [wintypes.HANDLE]
user32.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                             wintypes.LPVOID, wintypes.DWORD,
                                             ctypes.POINTER(wintypes.DWORD)]
kernel32.CreateProcessW.restype = wintypes.BOOL
kernel32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR,
                                    wintypes.LPVOID, wintypes.LPVOID,
                                    wintypes.BOOL, wintypes.DWORD,
                                    wintypes.LPVOID, wintypes.LPCWSTR,
                                    ctypes.POINTER(STARTUPINFO),
                                    ctypes.POINTER(PROCESS_INFORMATION)]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, ctypes.c_uint]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
kernel32.GetCurrentProcessId.restype = wintypes.DWORD
kernel32.GetCurrentThreadId.restype = wintypes.DWORD
user32.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT,
                                      wintypes.WPARAM, wintypes.LPARAM]
user32.SetWinEventHook.restype = wintypes.HANDLE
user32.SetWinEventHook.argtypes = [wintypes.DWORD, wintypes.DWORD,
                                   ctypes.c_void_p, WINEVENTPROC,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
user32.UnhookWinEvent.argtypes = [wintypes.HANDLE]
user32.GetMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND,
                               wintypes.UINT, wintypes.UINT]
user32.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
user32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                      ctypes.POINTER(wintypes.HANDLE)]
advapi32.DuplicateTokenEx.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                      ctypes.POINTER(SECURITY_ATTRIBUTES),
                                      ctypes.c_int, ctypes.c_int,
                                      ctypes.POINTER(wintypes.HANDLE)]
advapi32.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                         wintypes.LPVOID, wintypes.DWORD]
advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                         wintypes.LPVOID, wintypes.DWORD,
                                         ctypes.POINTER(wintypes.DWORD)]
advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR,
                                           ctypes.POINTER(LUID)]
advapi32.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL,
                                           ctypes.POINTER(TOKEN_PRIVILEGES),
                                           wintypes.DWORD, wintypes.LPVOID,
                                           wintypes.LPVOID]
advapi32.CreateProcessWithTokenW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                             wintypes.LPCWSTR, wintypes.LPWSTR,
                                             wintypes.DWORD, wintypes.LPVOID,
                                             wintypes.LPCWSTR,
                                             ctypes.POINTER(STARTUPINFO),
                                             ctypes.POINTER(PROCESS_INFORMATION)]
advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID),
    ctypes.POINTER(wintypes.DWORD)]
kernel32.LocalFree.argtypes = [wintypes.HLOCAL]


def _err(prefix: str) -> DesktopError:
    return DesktopError(prefix, ctypes.get_last_error())


def create_desktop(name: str, system_only: bool = False) -> wintypes.HANDLE:
    """Создаёт рабочий стол; system_only — DACL только для SYSTEM."""
    sa = None
    sd = wintypes.LPVOID()
    if system_only:
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                "D:(A;;GA;;;SY)", 1, ctypes.byref(sd), None):
            raise _err("не построен дескриптор безопасности")
        sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), sd, False)
    try:
        h = user32.CreateDesktopW(name, None, None, 0, GENERIC_ALL,
                                  ctypes.byref(sa) if sa else None)
        if not h:
            raise _err("CreateDesktopW")
        return h
    finally:
        if sd:
            kernel32.LocalFree(sd)


def open_desktop(name: str, access: int = GENERIC_ALL) -> Optional[wintypes.HANDLE]:
    h = user32.OpenDesktopW(name, 0, False, access)
    return h or None


def close_desktop(handle: wintypes.HANDLE) -> None:
    if handle:
        user32.CloseDesktop(handle)


def switch_to_desktop(name: str) -> None:
    """Переключает сеанс на рабочий стол по имени."""
    h = user32.OpenDesktopW(name, 0, False, DESKTOP_SWITCHDESKTOP)
    if not h:
        raise _err(f"OpenDesktopW({name})")
    try:
        if not user32.SwitchDesktop(h):
            raise _err(f"SwitchDesktop({name})")
    finally:
        user32.CloseDesktop(h)


def current_input_desktop_name() -> Optional[str]:
    """Имя текущего входного рабочего стола (обычно ``Default``)."""
    h = user32.OpenInputDesktop(0, False, DESKTOP_READOBJECTS)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(256)
        needed = wintypes.DWORD()
        if not user32.GetUserObjectInformationW(h, UOI_NAME, buf,
                                                ctypes.sizeof(buf),
                                                ctypes.byref(needed)):
            return None
        return buf.value
    finally:
        user32.CloseDesktop(h)


def desktop_exists(name: str) -> bool:
    h = user32.OpenDesktopW(name, 0, False, DESKTOP_READOBJECTS)
    if not h:
        return False
    user32.CloseDesktop(h)
    return True


def current_session_id() -> int:
    sid = wintypes.DWORD()
    if not kernel32.ProcessIdToSessionId(kernel32.GetCurrentProcessId(), ctypes.byref(sid)):
        raise _err("ProcessIdToSessionId")
    return int(sid.value)


def _winlogon_pid(session_id: int) -> int:
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        raise _err("CreateToolhelp32Snapshot")
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.lower() == "winlogon.exe":
                sid = wintypes.DWORD()
                if kernel32.ProcessIdToSessionId(entry.th32ProcessID, ctypes.byref(sid)):
                    if sid.value == session_id:
                        return int(entry.th32ProcessID)
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    raise DesktopError("winlogon.exe не найден в сеансе; нужны права администратора")


def enable_privilege(name: str) -> None:
    """Включает привилегию в токене текущего процесса."""
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(),
                                     TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                                     ctypes.byref(token)):
        raise _err(f"OpenProcessToken({name})")
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            raise _err(f"LookupPrivilegeValue({name})")
        tp = TOKEN_PRIVILEGES(1, (LUID_AND_ATTRIBUTES * 1)(
            LUID_AND_ATTRIBUTES(luid, SE_PRIVILEGE_ENABLED)))
        if not advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0,
                                              None, None):
            raise _err(f"AdjustTokenPrivileges({name})")
        if ctypes.get_last_error() == 1300:  # ERROR_NOT_ALL_ASSIGNED
            raise DesktopError(f"{name} не выдан процессу")
    finally:
        kernel32.CloseHandle(token)


def enable_debug_privilege() -> None:
    enable_privilege("SeDebugPrivilege")


def _system_token(session_id: int) -> wintypes.HANDLE:
    enable_debug_privilege()
    pid = _winlogon_pid(session_id)
    proc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    if not proc:
        raise DesktopError("OpenProcess(winlogon): нужны права администратора")
    token = wintypes.HANDLE()
    dup = wintypes.HANDLE()
    try:
        if not advapi32.OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY,
                                         ctypes.byref(token)):
            raise _err("OpenProcessToken(winlogon)")
        if not advapi32.DuplicateTokenEx(token, MAXIMUM_ALLOWED, None,
                                         SECURITY_IMPERSONATION, TOKEN_PRIMARY,
                                         ctypes.byref(dup)):
            raise _err("DuplicateTokenEx")
        current = wintypes.DWORD()
        needed = wintypes.DWORD()
        if not advapi32.GetTokenInformation(dup, TOKEN_SESSION_ID, ctypes.byref(current),
                                            ctypes.sizeof(current), ctypes.byref(needed)):
            raise _err("GetTokenInformation(TokenSessionId)")
        if current.value != session_id:
            sid = wintypes.DWORD(session_id)
            if not advapi32.SetTokenInformation(dup, TOKEN_SESSION_ID, ctypes.byref(sid),
                                                ctypes.sizeof(sid)):
                raise DesktopError(
                    "SetTokenInformation(TokenSessionId): нужен SeTcbPrivilege "
                    "(токен winlogon другого сеанса)")
        return dup
    finally:
        if token:
            kernel32.CloseHandle(token)
        kernel32.CloseHandle(proc)


def launch_process(command: list[str], desktop: str, cwd: Optional[str] = None,
                   system: bool = False, session_id: int = 0) -> int:
    """Запускает процесс в указанном рабочем столе; возвращает PID.

    system=False — от текущего пользователя (для безопасного стенда);
    system=True — с дублированным токеном SYSTEM (нужны права администратора).
    """
    if not command:
        raise ValueError("пустая команда")
    cmdline = ctypes.create_unicode_buffer(" ".join(f'"{c}"' if " " in c else c
                                                    for c in command))
    si = STARTUPINFO()
    si.cb = ctypes.sizeof(STARTUPINFO)
    si.lpDesktop = desktop
    pi = PROCESS_INFORMATION()
    token = None
    try:
        if system:
            token = _system_token(session_id)
            fn = advapi32.CreateProcessAsUserW
            fn.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR,
                           wintypes.LPVOID, wintypes.LPVOID, wintypes.BOOL,
                           wintypes.DWORD, wintypes.LPVOID, wintypes.LPCWSTR,
                           ctypes.POINTER(STARTUPINFO), ctypes.POINTER(PROCESS_INFORMATION)]
            ok = fn(token, None, cmdline, None, None, False,
                    CREATE_UNICODE_ENVIRONMENT, None, cwd, ctypes.byref(si),
                    ctypes.byref(pi))
            if not ok and ctypes.get_last_error() == 1314:
                # Администратору обычно не выдан SeAssignPrimaryTokenPrivilege;
                # CreateProcessWithTokenW требует SeImpersonatePrivilege.
                enable_privilege("SeImpersonatePrivilege")
                ok = advapi32.CreateProcessWithTokenW(
                    token, 0, None, cmdline, CREATE_UNICODE_ENVIRONMENT, None,
                    cwd, ctypes.byref(si), ctypes.byref(pi))
        else:
            ok = kernel32.CreateProcessW(None, cmdline, None, None, False,
                                         CREATE_UNICODE_ENVIRONMENT, None, cwd,
                                         ctypes.byref(si), ctypes.byref(pi))
        if not ok:
            raise _err("CreateProcess")
        return int(pi.dwProcessId)
    finally:
        if token:
            kernel32.CloseHandle(token)
        if pi.hProcess:
            kernel32.CloseHandle(pi.hProcess)
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)


def terminate_process(pid: int, code: int = 1) -> None:
    handle = kernel32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
    if not handle:
        return
    try:
        kernel32.TerminateProcess(handle, code)
    finally:
        kernel32.CloseHandle(handle)


def process_alive(pid: int) -> bool:
    h = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return False
    kernel32.CloseHandle(h)
    return True


class DesktopWatchdog(threading.Thread):
    """Возвращает сеанс на рабочий стол проверки и следит за временем ухода.

    Уход фиксируется один раз на эпизод (``leaves``), при первом обнаружении
    вызывается ``on_leave`` (аудит DESKTOP_LEFT без повторов). На обычный
    рабочий стол (Default и т.п.) сеанс возвращается сразу; с защищённого
    стола Winlogon возврат невозможен, там только отсчитывается время
    отсутствия. Если отсутствие длится дольше ``left_timeout_s``, один раз
    вызывается ``on_timeout`` — служба завершает сеанс пользователя.
    """

    def __init__(self, desktop: str, stop_event: threading.Event,
                 on_leave: Optional[callable] = None, interval_s: float = 0.2,
                 on_timeout: Optional[callable] = None,
                 left_timeout_s: Optional[float] = None) -> None:
        super().__init__(name="keyauth-desktop-watchdog", daemon=True)
        self._desktop = desktop
        self._stopped = stop_event
        self._on_leave = on_leave
        self._interval = interval_s
        self._on_timeout = on_timeout
        self._left_timeout_s = (None if left_timeout_s is None
                                else float(left_timeout_s))
        if self._left_timeout_s is not None and self._left_timeout_s <= 0:
            self._left_timeout_s = None
        self.leaves = 0
        self.failures = 0
        self.timeouts = 0
        self._away = False
        self._away_since: Optional[float] = None
        self._timeout_fired = False

    @staticmethod
    def _notify(callback) -> None:
        if callback is None:
            return
        try:
            callback()
        except Exception:  # noqa: BLE001 — сторож не должен падать
            pass  # nosec B110 — ошибка обработчика не должна останавливать сторож

    def run(self) -> None:
        while not self._stopped.is_set():
            name = current_input_desktop_name()
            now = time.monotonic()
            if name == self._desktop:
                if self._away:
                    self._away = False
                    self._away_since = None
            else:
                if not self._away:
                    self._away = True
                    self._away_since = now
                    self.leaves += 1
                    self._notify(self._on_leave)
                if name is not None and name.casefold() != "winlogon":
                    # Обычный рабочий стол — немедленный возврат на стол проверки.
                    try:
                        switch_to_desktop(self._desktop)
                    except DesktopError:
                        self.failures += 1
                # С защищённого стола Winlogon вернуться нельзя: считаем время.
                if (self._left_timeout_s is not None and not self._timeout_fired
                        and self._away_since is not None
                        and now - self._away_since >= self._left_timeout_s):
                    self._timeout_fired = True
                    self.timeouts += 1
                    self._notify(self._on_timeout)
            self._stopped.wait(self._interval)


class AutoReturn:
    """Таймер аварийного возврата на исходный рабочий стол."""

    def __init__(self, original: str, delay_s: float) -> None:
        self._original = original
        self._timer = threading.Timer(delay_s, self._return)
        self._timer.daemon = True
        self._timer.start()

    def _return(self) -> None:
        try:
            switch_to_desktop(self._original)
        except DesktopError:
            pass

    def cancel(self) -> None:
        self._timer.cancel()


class DesktopSwitchHook(threading.Thread):
    """Событие EVENT_SYSTEM_DESKTOPSWITCH (включая защищённый стол Winlogon).

    На Win-Test (Windows 11 25H2, 17.12.2026) опрос OpenInputDesktop в сеансе
    пользователя от SYSTEM видит защищённый стол как ``Winlogon``; хук даёт
    точные моменты переключений (счётчик events и обработчик для журнала).
    Возврат с защищённого стола программно невозможен: сеанс возвращается,
    когда пользователь сам отпускает его (Esc), тогда сторож видит ``Default``
    и переключает сеанс на ``keyauth_verify``.
    """

    def __init__(self, on_switch: Optional[callable] = None) -> None:
        super().__init__(name="keyauth-desktop-switch-hook", daemon=True)
        self._on_switch = on_switch
        self._tid = 0
        self._ready = threading.Event()
        self._proc = WINEVENTPROC(self._event)
        self.events = 0

    def run(self) -> None:
        self._tid = int(kernel32.GetCurrentThreadId())
        hook = user32.SetWinEventHook(EVENT_SYSTEM_DESKTOPSWITCH,
                                      EVENT_SYSTEM_DESKTOPSWITCH, None,
                                      self._proc, 0, 0, WINEVENT_OUTOFCONTEXT)
        self._ready.set()
        if not hook:
            return
        msg = MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            user32.UnhookWinEvent(hook)

    def _event(self, hook, event, hwnd, id_object, id_child, thread, time_ms) -> None:
        self.events += 1
        if self._on_switch is not None:
            try:
                self._on_switch()
            except Exception:  # noqa: BLE001 — обработчик не должен ломать хук
                pass  # nosec B110 — событие уже учтено

    def start(self) -> None:
        super().start()
        self._ready.wait(timeout=2)

    def stop(self) -> None:
        if self._tid:
            user32.PostThreadMessageW(self._tid, WM_QUIT, 0, 0)
