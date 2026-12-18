"""Проверка пароля Windows и управление сеансом/рабочим столом.

verify_windows_password — LogonUserW (пароль не хранится, после проверки
дескриптор закрывается). account_sid — LookupAccountNameW +
ConvertSidToStringSidW (строковый SID учётной записи).

Служба станции работает в сеансе 0, а рабочие столы и переключение рабочих
столов принадлежат интерактивному сеансу пользователя. Поэтому действия
реакции адресуются сеансу пользователя, который находится перечислением
сеансов WTS (find_user_session):

- switch_to_verification_desktop — экран проверки на отдельном рабочем столе
  в сеансе пользователя (через процесс-исполнитель реакции, reaction_relay);
  возвращает True, если повторная проверка пройдена, False — если нет, None —
  если режим без обработчика (переключение на стол своего сеанса).
- logoff_session — WTSLogoffSession сеанса пользователя.
- lock_workstation — LockWorkStation в сеансе пользователя (вызов запускается
  в этом сеансе от SYSTEM), вне интерактивного сеанса — напрямую.
- Тайм-аут отсутствия на столе проверки (вариант 1 защиты от Ctrl+Alt+Del):
  если пользователь дольше desktop_left_timeout_s остаётся на защищённом столе
  Winlogon или вне keyauth_verify, служба получает событие desktop_timeout и
  завершает сеанс (обработчик задаётся set_desktop_timeout_handler).
"""
from __future__ import annotations

import ctypes
import time
from ctypes import wintypes
from typing import Optional

from ..interface import SessionController
from ._winbase import ensure_windows

LOGON32_LOGON_INTERACTIVE = 2
LOGON32_PROVIDER_DEFAULT = 0
DESKTOP_SWITCHDESKTOP = 0x0100
WTS_CURRENT_SERVER_HANDLE = 0
WTS_CURRENT_SESSION = -1
WTS_ACTIVE = 0
WTS_CONNECTED = 1
WTS_USER_NAME = 5
WTS_DOMAIN_NAME = 7
_VERIFY_DESKTOP = "keyauth_verify"
_SID_MAX_BYTES = 68         # SECURITY_MAX_SID_SIZE
_DOMAIN_MAX_CHARS = 256


class WTS_SESSION_INFOW(ctypes.Structure):
    _fields_ = [
        ("SessionId", wintypes.DWORD),
        ("pWinStationName", wintypes.LPWSTR),
        ("State", ctypes.c_int),
    ]


_wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
_wtsapi32.WTSEnumerateSessionsW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
    ctypes.POINTER(ctypes.POINTER(WTS_SESSION_INFOW)),
    ctypes.POINTER(wintypes.DWORD),
]
_wtsapi32.WTSEnumerateSessionsW.restype = wintypes.BOOL
_wtsapi32.WTSQuerySessionInformationW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
    ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD),
]
_wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
_wtsapi32.WTSFreeMemory.argtypes = [wintypes.LPVOID]
_wtsapi32.WTSFreeMemory.restype = None
_wtsapi32.WTSLogoffSession.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL]
_wtsapi32.WTSLogoffSession.restype = wintypes.BOOL
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32.LookupAccountNameW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPVOID,
    ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
]
_advapi32.LookupAccountNameW.restype = wintypes.BOOL
_advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
_advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
_kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
_kernel32.LocalFree.restype = wintypes.HLOCAL


def account_sid_for(username: str) -> Optional[str]:
    """Строковый SID учётной записи (LookupAccountNameW); None, если не найдена."""
    sid = ctypes.create_string_buffer(_SID_MAX_BYTES)
    sid_size = wintypes.DWORD(_SID_MAX_BYTES)
    domain = ctypes.create_unicode_buffer(_DOMAIN_MAX_CHARS)
    domain_size = wintypes.DWORD(_DOMAIN_MAX_CHARS)
    use = wintypes.DWORD()
    if not _advapi32.LookupAccountNameW(
            None, username, sid, ctypes.byref(sid_size), domain,
            ctypes.byref(domain_size), ctypes.byref(use)):
        return None
    text = wintypes.LPWSTR()
    if not _advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return text.value
    finally:
        _kernel32.LocalFree(text)


def list_sessions() -> list[dict]:
    """Сеансы WTS: список словарей session_id, name, state."""
    ensure_windows()
    pp = ctypes.POINTER(WTS_SESSION_INFOW)()
    count = wintypes.DWORD()
    if not _wtsapi32.WTSEnumerateSessionsW(
            wintypes.HANDLE(0), 0, 1, ctypes.byref(pp), ctypes.byref(count)):
        return []
    try:
        return [{"session_id": int(pp[i].SessionId),
                 "name": pp[i].pWinStationName or "",
                 "state": int(pp[i].State)} for i in range(count.value)]
    finally:
        _wtsapi32.WTSFreeMemory(ctypes.cast(pp, wintypes.LPVOID))


def _session_string(session_id: int, info_class: int) -> Optional[str]:
    buf = wintypes.LPWSTR()
    needed = wintypes.DWORD()
    if not _wtsapi32.WTSQuerySessionInformationW(
            wintypes.HANDLE(0), session_id, info_class,
            ctypes.byref(buf), ctypes.byref(needed)):
        return None
    try:
        return buf.value or ""
    finally:
        _wtsapi32.WTSFreeMemory(ctypes.cast(buf, wintypes.LPVOID))


def find_user_session(username: str = "", sid: str = "") -> Optional[tuple[int, str]]:
    """Интерактивный сеанс пользователя: (session_id, имя учётной записи).

    Перебираются активные (WTSActive), затем подключённые (WTSConnected) сеансы;
    имя сверяется без учёта регистра, при заданном SID — ещё и по SID.
    """
    ensure_windows()
    target = (username or "").casefold()
    sessions = sorted(list_sessions(),
                      key=lambda s: 0 if s["state"] == WTS_ACTIVE else 1)
    for s in sessions:
        if s["session_id"] == 0 or s["state"] not in (WTS_ACTIVE, WTS_CONNECTED):
            continue
        name = _session_string(s["session_id"], WTS_USER_NAME)
        if not name:
            continue
        if target and name.casefold() != target:
            continue
        if sid:
            try:
                found_sid = account_sid_for(name)
            except OSError:
                found_sid = None
            if found_sid and found_sid != sid:
                continue
        return s["session_id"], name
    return None


class WindowsSessionController(SessionController):
    def __init__(self, username: str = "", user_sid: Optional[str] = None,
                 *, audit=None, reverify_timeout_s: float = 180.0,
                 desktop_left_timeout_s: float = 45.0,
                 diag_dir: str = "", log=None) -> None:
        ensure_windows()
        self._advapi32 = ctypes.windll.advapi32
        self._user32 = ctypes.windll.user32
        self._k32 = ctypes.windll.kernel32
        self._wtsapi32 = ctypes.windll.wtsapi32
        self._username = username or ""
        self._user_sid = user_sid
        self._audit = audit
        self._reverify_timeout_s = float(reverify_timeout_s)
        self._desktop_left_timeout_s = float(desktop_left_timeout_s)
        self._diag_dir = diag_dir or ""
        self._log = log
        self._reverify = None
        self._desktop_timeout_handler = None
        self._desktop_timed_out = False
        self.last_reverify = None

    def set_desktop_timeout_handler(self, handler) -> None:
        """Обработчик тайм-аута отсутствия на столе проверки.

        Вызывается без аргументов (обычно StationService.on_desktop_timeout ->
        Reactor: аудит и завершение сеанса). Если не задан, контроллер сам
        пишет аудит и завершает сеанс.
        """
        self._desktop_timeout_handler = handler

    def set_reverify_handler(self, handler) -> None:
        """Обработчик повторной проверки после блокировки.

        handler(username, password, key_times) -> LoginDecision; обычно это
        StationService.submit_verification. Пока обработчик не задан,
        switch_to_verification_desktop переключает рабочий стол своего сеанса.
        """
        self._reverify = handler

    def verify_windows_password(self, username: str, password: str) -> bool:
        token = wintypes.HANDLE()
        ok = self._advapi32.LogonUserW(
            username, None, password, LOGON32_LOGON_INTERACTIVE,
            LOGON32_PROVIDER_DEFAULT, ctypes.byref(token))
        if ok and token:
            self._k32.CloseHandle(token)
            return True
        return False

    def account_sid(self, username: str) -> Optional[str]:
        return account_sid_for(username)

    def session_username(self, session_id: int) -> Optional[str]:
        """Имя учётной записи, вошедшей в сеанс (WTS); None, если сеанс пуст."""
        name = _session_string(int(session_id), WTS_USER_NAME)
        return name or None

    def _screen_verifier(self, username: str):
        from .screen_session import screen_decision

        def verifier(resp):
            decision = self._reverify(
                username, resp.password,
                [(float(a), float(b)) for a, b in resp.key_times])
            return screen_decision(decision)
        return verifier

    def _run_screen(self, session_id: int, username: str, *, attempt: int = 1,
                    max_attempts: int = 1, log_prefix: str = "реакция"):
        from .reaction_relay import UserSessionScreenRelay
        self._desktop_timed_out = False
        diag: dict[str, str] = {}
        if self._diag_dir:
            import os
            diag["KEYAUTH_SCREEN_ERROR_LOG"] = os.path.join(
                self._diag_dir, "reaction_screen.log")
            diag["KEYAUTH_SESSION_LOG"] = os.path.join(
                self._diag_dir, "reaction_session.log")

        def on_event(kind: str) -> None:
            if kind == "desktop_left":
                self._emit("desktop_left")
            elif kind == "desktop_timeout":
                self._on_desktop_timeout(session_id)

        self._log_line(f"{log_prefix}: экран проверки в сеансе {session_id} "
                       f"(пользователь {username})")
        relay = UserSessionScreenRelay(
            session_id, self._screen_verifier(username),
            timeout_s=self._reverify_timeout_s, on_event=on_event, diag=diag,
            desktop_left_timeout_s=self._desktop_left_timeout_s)
        try:
            result = relay.run(username, attempt=attempt, max_attempts=max_attempts)
        except Exception as exc:
            self._log_line(f"{log_prefix}: экран не показан: "
                           f"{type(exc).__name__}: {exc}")
            raise
        if result.decision is None:
            self._log_line(f"{log_prefix}: проверка не выполнена: "
                           f"{result.error or 'экран не вернул решение'}")
        else:
            self._log_line(
                f"{log_prefix}: проверка "
                f"{'пройдена' if result.decision.accepted else 'не пройдена'}"
                f" ({result.elapsed_s:.1f} с, уходов {result.leaves})")
        return result

    def verify_session_logon(self, session_id: int) -> bool:
        """Экран проверки по уведомлению службы о входе в сеанс.

        Определяет пользователя сеанса, сверяет его с владельцем станции,
        показывает экран в этом сеансе (до трёх попыток ввода) и возвращает
        True при успешной проверке; при непрохождении сеанс завершается.
        """
        if self._reverify is None:
            return False
        username = None
        for _ in range(20):
            username = self.session_username(int(session_id))
            if username:
                break
            time.sleep(1.0)
        if not username:
            return False
        if self._username and username.casefold() != self._username.casefold():
            self._log_line(f"вход: сеанс {session_id} — чужая учётная запись "
                           f"{username}, пропуск")
            return False
        if self._user_sid:
            try:
                found = account_sid_for(username)
            except OSError:
                found = None
            if found and found != self._user_sid:
                self._log_line(f"вход: сеанс {session_id} — SID {username} "
                               f"не совпадает с владельцем станции, пропуск")
                return False
        time.sleep(1.0)     # рабочий стол сеанса успевает создаться
        result = None
        for attempt_no in (1, 2):
            try:
                result = self._run_screen(int(session_id), username, attempt=1,
                                          max_attempts=3, log_prefix="вход")
            except Exception:
                result = None
            # Экран показан только при полученном решении. Если процесс экрана не
            # смог переключиться (например, сеанс ещё не готов сразу после входа),
            # — одна повторная попытка; после тайм-аута на Winlogon повтора нет.
            if result is not None and result.decision is not None:
                break
            if self._desktop_timed_out:
                break
            if attempt_no == 1:
                time.sleep(3.0)
        if result is None:
            self._log_line(f"вход: экран проверки не показан, сеанс {session_id} "
                           "завершается")
            try:
                self._logoff_session_id(int(session_id))
            except Exception:
                pass
            return False
        self.last_reverify = result
        if result.decision is not None and result.decision.accepted:
            return True
        self._log_line(f"вход: проверка не пройдена, сеанс {session_id} завершается")
        try:
            self._logoff_session_id(int(session_id))
        except Exception:
            pass
        return False

    def _emit(self, kind_name: str, **fields) -> None:
        if self._audit is None:
            return
        try:
            from ...service.audit import AuditKind
            self._audit.emit(AuditKind(kind_name), **fields)
        except Exception:  # noqa: BLE001 — журнал не должен срывать реакцию
            pass

    def _on_desktop_timeout(self, session_id: int) -> None:
        """Пользователь дольше тайм-аута вне рабочего стола проверки.

        Штатный путь — обработчик службы (Reactor: аудит + logoff_session);
        без обработчика контроллер сам пишет аудит и завершает сеанс.
        """
        self._log_line(
            f"реакция: отсутствие на столе проверки дольше "
            f"{self._desktop_left_timeout_s:.0f} с (сеанс {session_id}) — "
            "завершение сеанса")
        if self._desktop_timeout_handler is not None:
            try:
                self._desktop_timeout_handler()
                self._desktop_timed_out = True
                return
            except Exception as exc:  # noqa: BLE001 — остаётся запасной путь
                self._log_line(f"реакция: ошибка обработки тайм-аута: "
                               f"{type(exc).__name__}: {exc}")
        self._desktop_timed_out = True
        self._emit("desktop_left", reason="timeout")
        self._emit("session_logoff", reason="desktop_left_timeout")
        try:
            self._logoff_session_id(int(session_id))
        except Exception as exc:  # noqa: BLE001 — сеанс мог уже завершиться
            self._log_line(f"реакция: сеанс {session_id} не завершён: "
                           f"{type(exc).__name__}: {exc}")

    def _target_session(self) -> Optional[tuple[int, str]]:
        return find_user_session(self._username, self._user_sid or "")

    def _log_line(self, message: str) -> None:
        if self._log is None:
            return
        try:
            self._log(message)
        except Exception:  # noqa: BLE001 — журнал не должен срывать реакцию
            pass

    def switch_to_verification_desktop(self):
        """Блокировка станции: экран проверки в сеансе пользователя.

        С обработчиком повторной проверки запускает процесс-исполнитель в
        интерактивном сеансе (reaction_worker): тот создаёт рабочий стол
        `keyauth_verify`, запускает на нём экран, переключает сеанс и
        возвращает ответ экрана в обработчик. Возвращает True, если повторная
        проверка пройдена, и False, если не пройдена (Reactor завершает сеанс).
        Без обработчика — прежнее переключение рабочего стола своего сеанса.
        """
        if self._reverify is None:
            desktop = self._user32.OpenDesktopW(_VERIFY_DESKTOP, 0, False,
                                                DESKTOP_SWITCHDESKTOP)
            if not desktop:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not self._user32.SwitchDesktop(desktop):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                self._user32.CloseDesktop(desktop)
            return None

        found = self._target_session()
        if found is None:
            raise RuntimeError("интерактивный сеанс пользователя не найден")
        session_id, username = found
        result = self._run_screen(session_id, username, attempt=1,
                                  max_attempts=1, log_prefix="реакция")
        self.last_reverify = result
        if result.decision is None:
            raise RuntimeError(
                "повторная проверка не выполнена: "
                f"{result.error or 'экран не вернул решение'}")
        return bool(result.decision.accepted)

    def lock_workstation(self) -> None:
        found = self._target_session()
        if found is not None:
            from .desktop import current_session_id, launch_process
            if found[0] != current_session_id():
                # LockWorkStation действует на сеанс вызывающего процесса;
                # из сеанса 0 вызываем её в сеансе пользователя от SYSTEM.
                launch_process(
                    [r"C:\Windows\System32\rundll32.exe", "user32.dll,LockWorkStation"],
                    r"WinSta0\Default", system=True, session_id=found[0])
                return
        if not self._user32.LockWorkStation():
            raise ctypes.WinError(ctypes.get_last_error())

    def _logoff_session_id(self, session_id: int) -> None:
        if not self._wtsapi32.WTSLogoffSession(
                wintypes.HANDLE(0), int(session_id) & 0xFFFFFFFF, False):
            raise ctypes.WinError(ctypes.get_last_error())

    def logoff_session(self) -> None:
        found = self._target_session()
        if found is None and (self._username or self._user_sid):
            raise RuntimeError("интерактивный сеанс пользователя не найден")
        session_id = found[0] if found is not None else WTS_CURRENT_SESSION
        self._logoff_session_id(session_id)
