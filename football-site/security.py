"""Защитные функции: CSRF, лимиты запросов, шифрование данных, 2FA (TOTP), проверка ввода."""
import base64
import hashlib
import hmac
import re
import secrets
import struct
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from cryptography.fernet import Fernet, InvalidToken
from flask import abort, current_app, request, session

# ---------- CSRF ----------

def csrf_token() -> str:
    tok = session.get("_csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf"] = tok
    return tok


def check_csrf():
    """Проверяет токен из формы или заголовка X-CSRF-Token на всех изменяющих запросах."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sent = request.headers.get("X-CSRF-Token") or request.form.get("_csrf", "")
    real = session.get("_csrf", "")
    if not real or not sent or not hmac.compare_digest(sent, real):
        abort(400, "csrf")
    # Дополнительно: запрос должен прийти с нашего же сайта
    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
        abort(400, "origin")


# ---------- Лимиты запросов (защита от перебора паролей и спама) ----------

class RateLimiter:
    """Скользящее окно в памяти. Для нескольких серверов заменить на Redis."""

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window: int) -> bool:
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self._hits) > 50000:  # защита памяти
                self._hits.clear()
            return True


limiter = RateLimiter()


def rate_limit(bucket: str, limit: int, window: int, post_only: bool = False):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if current_app.config.get("TESTING_NO_LIMITS") or (post_only and request.method == "GET"):
                return fn(*a, **kw)
            key = f"{bucket}:{request.remote_addr}"
            if not limiter.hit(key, limit, window):
                abort(429)
            return fn(*a, **kw)
        return wrapper
    return deco


# ---------- Шифрование персональных данных в базе ----------

_fernet = None


def init_crypto(key: str):
    global _fernet
    _fernet = Fernet(key.encode() if isinstance(key, str) else key)


def enc(text: str) -> str:
    if text is None:
        return None
    return _fernet.encrypt(text.encode()).decode()


def dec(token: str) -> str:
    if not token:
        return ""
    try:
        return _fernet.decrypt(token.encode()).decode()
    except InvalidToken:
        return "[ошибка ключа]"


# ---------- Двухфакторная защита админки (TOTP, Google Authenticator) ----------

def totp_new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp_at(secret: str, counter: int) -> str:
    pad = "=" * (-len(secret) % 8)
    key = base64.b32decode(secret + pad, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_verify(secret: str, code: str, last_used_step: int = 0):
    """Возвращает номер шага при успехе (для защиты от повторного ввода того же кода)."""
    code = (code or "").strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    step = int(time.time() // 30)
    for s in (step - 1, step, step + 1):
        if s > last_used_step and hmac.compare_digest(_totp_at(secret, s), code):
            return s
    return None


# ---------- Проверка ввода ----------

EMAIL_RE = re.compile(r"^[^@\s<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
COMMON_PASSWORDS = {
    "12345678", "123456789", "1234567890", "qwerty123", "password", "password1",
    "qwertyuiop", "11111111", "iloveyou", "football", "football1", "футбол123",
}


def clean_text(value: str, max_len: int) -> str:
    value = (value or "").strip()
    value = re.sub(r"[\x00-\x1f\x7f]", "", value)
    return value[:max_len]


def valid_email(v: str) -> bool:
    return bool(EMAIL_RE.match(v or ""))


def normalize_phone(v: str):
    digits = re.sub(r"\D", "", v or "")
    if len(digits) == 11 and digits[0] in "78":
        digits = "7" + digits[1:]
    elif len(digits) == 10:
        digits = "7" + digits
    if len(digits) != 11:
        return None
    return "+" + digits


def password_problem(pw: str):
    if len(pw) < 10:
        return "Пароль должен быть не короче 10 символов"
    if len(pw) > 128:
        return "Слишком длинный пароль"
    if pw.lower() in COMMON_PASSWORDS:
        return "Этот пароль слишком простой"
    if not (re.search(r"[A-Za-zА-Яа-я]", pw) and re.search(r"\d", pw)):
        return "Добавьте в пароль буквы и цифры"
    return None


def csv_safe(v) -> str:
    """Защита от CSV-инъекций при экспорте в Excel."""
    s = "" if v is None else str(v)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s
