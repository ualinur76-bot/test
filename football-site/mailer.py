"""Отправка кодов подтверждения на почту через Gmail (SMTP с паролем приложения).

Настройки только в переменных окружения Vercel, в коде их нет:
  SMTP_USER      ваша почта Gmail, с которой уходят письма
  SMTP_PASSWORD  пароль приложения Google (16 букв), не обычный пароль от почты
"""
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr

from flask import current_app


def mail_on() -> bool:
    c = current_app.config
    return c.get("MAIL_OUTBOX") is not None or bool(c.get("SMTP_USER") and c.get("SMTP_PASSWORD"))


def send_code(to_email: str, code: str, purpose: str) -> bool:
    c = current_app.config
    what = {"register": "подтверждения регистрации", "admin": "входа в панель управления"}.get(purpose, "входа")
    subject = f"Код {what}: {code}"
    text = (f"Ваш код {what} на сайте {c['SITE_NAME']}: {code}\n\n"
            "Код действует 10 минут. Никому его не сообщайте, сотрудники академии его не спрашивают.\n"
            "Если вы ничего не запрашивали, просто удалите это письмо.")
    if c.get("MAIL_OUTBOX") is not None:  # режим проверок: письмо не уходит наружу
        c["MAIL_OUTBOX"].append({"to": to_email, "code": code, "purpose": purpose})
        return True
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((c["SITE_NAME"], c["SMTP_USER"]))
    msg["To"] = to_email
    msg.set_content(text)
    try:
        with smtplib.SMTP(c.get("SMTP_HOST") or "smtp.gmail.com", int(c.get("SMTP_PORT") or 587), timeout=10) as s:
            s.starttls(context=ssl.create_default_context())
            s.login(c["SMTP_USER"], c["SMTP_PASSWORD"])
            s.send_message(msg)
        return True
    except Exception:  # подробности ошибки не показываем посетителю
        current_app.logger.exception("mail send failed")
        return False
