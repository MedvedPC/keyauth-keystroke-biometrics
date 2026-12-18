"""Одноразовые пароли TOTP для администраторов панели (RFC 6238).

Параметры совместимы с Google Authenticator и аналогами: HMAC-SHA1, 6 цифр,
шаг 30 секунд, отсчёт от T0 = 0. Секрет — 160 случайных бит (RFC 4226,
рекомендуемая длина), передаётся в приложение ссылкой otpauth:// в QR-коде
(библиотека segno, SVG) или вручную ключом base32.

Проверка кода:
- допускается рассинхронизация часов на window шагов в каждую сторону;
- номер шага принятого кода запоминается, коды с номером шага не больше
  последнего принятого отвергаются — один код нельзя использовать дважды
  (RFC 6238, п. 5.2);
- сравнение кодов — за постоянное время.

Реализация на стандартных модулях hmac/hashlib, проверена тестовыми
векторами RFC 6238 (приложение B).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import secrets
import struct
from typing import Optional
from urllib.parse import quote, urlencode

STEP_S = 30
DIGITS = 6
SECRET_BYTES = 20


def generate_secret() -> bytes:
    """Новый секрет TOTP (160 бит)."""
    return secrets.token_bytes(SECRET_BYTES)


def secret_base32(secret: bytes) -> str:
    """Ключ для ручного ввода в приложение: base32 без выравнивания «=»."""
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def hotp(secret: bytes, counter: int, digits: int = DIGITS) -> str:
    """HOTP (RFC 4226): HMAC-SHA1 от счётчика и динамическое усечение."""
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def time_step(unix_time: float, step: int = STEP_S) -> int:
    return int(unix_time // step)


def totp(secret: bytes, unix_time: float, digits: int = DIGITS, step: int = STEP_S) -> str:
    """TOTP (RFC 6238) для момента unix_time."""
    return hotp(secret, time_step(unix_time, step), digits)


def verify(secret: bytes, code: str, unix_time: float, last_step: int,
           window: int = 1) -> Optional[int]:
    """Номер шага принятого кода или None.

    Код принимается, если совпадает с кодом одного из шагов
    [t − window, t + window] и этот шаг больше last_step (защита от повторного
    использования кода).
    """
    if not isinstance(code, str):
        return None
    code = code.strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    current = time_step(unix_time)
    matched = None
    for candidate in range(current - window, current + window + 1):
        # Сравниваются все шаги окна, чтобы время ответа не зависело от совпадения.
        if hmac.compare_digest(hotp(secret, candidate), code) and candidate > last_step:
            matched = candidate if matched is None else max(matched, candidate)
    return matched


def provisioning_uri(secret: bytes, account: str, issuer: str) -> str:
    """Ссылка otpauth:// для приложения-аутентификатора."""
    label = quote(f"{issuer}:{account}", safe="")
    params = urlencode({"secret": secret_base32(secret), "issuer": issuer,
                        "algorithm": "SHA1", "digits": DIGITS, "period": STEP_S})
    return f"otpauth://totp/{label}?{params}"


def qr_svg(uri: str) -> bytes:
    """QR-код ссылки otpauth:// в формате SVG (библиотека segno)."""
    import segno   # зависимость сервера (группа server); импорт — только при отрисовке QR

    buffer = io.BytesIO()
    segno.make(uri, error="m", micro=False).save(
        buffer, kind="svg", scale=5, border=2, xmldecl=False, dark="#000", light="#fff")
    return buffer.getvalue()
