"""Отправка кодов подтверждения на почту через Gmail (SMTP с паролем приложения).

Настройки только в переменных окружения Vercel, в коде их нет:
  SMTP_USER      ваша почта Gmail, с которой уходят письма
  SMTP_PASSWORD  пароль приложения Google (16 букв), не обычный пароль от почты
"""
import html
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr

from flask import current_app, request


def mail_on() -> bool:
    c = current_app.config
    return c.get("MAIL_OUTBOX") is not None or bool(c.get("SMTP_USER") and c.get("SMTP_PASSWORD"))


PHOTO = ("https://images.unsplash.com/photo-1600077063877-22118d6290eb?ixlib=rb-4.1.0&auto=format"
         "&fit=crop&crop=focalpoint&fp-x=0.5&fp-y=0.5&w=1120&h=560&q=80")

TEXTS = {
    "register": ("Добро пожаловать в академию",
                 "Осталось подтвердить почту. Введите этот код на сайте, и кабинет родителя будет готов"),
    "login": ("Код для входа в кабинет",
              "Введите его на сайте. В кабинете видно решение тренера по вашей заявке"),
    "admin": ("Код для входа в панель",
              "Кто-то входит в панель управления сайтом. Если это не вы, смените пароль от почты"),
}


def _html(code, purpose, c, site_url):
    title, lead = TEXTS.get(purpose, TEXTS["login"])
    e = html.escape
    digits = "&nbsp;".join(code)
    return f"""<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)}</title></head>
<body style="margin:0;padding:0;background:#f5f5f5;">
<div style="display:none;max-height:0;overflow:hidden;">{e(code)} - ваш код. Действует 10 минут</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f5f5f5;">
<tr><td align="center" style="padding:24px 12px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:560px;background:#ffffff;font-family:Montserrat,Arial,Helvetica,sans-serif;color:#2b2b2b;">
  <tr><td align="center" style="background:#2b2b2b;padding:22px 24px;">
    <table role="presentation" cellpadding="0" cellspacing="0"><tr><td style="border:1px solid #ffffff;padding:8px 18px;text-align:center;">
      <div style="font-size:20px;letter-spacing:8px;color:#ffffff;font-weight:300;">СТАРТ</div>
      <div style="font-size:8px;letter-spacing:3px;color:#ffffff;text-transform:uppercase;margin-top:2px;">футбольная академия</div>
    </td></tr></table>
  </td></tr>
  <tr><td><img src="{PHOTO}" width="560" alt="Дети играют в футбол на тренировке" style="display:block;width:100%;max-width:560px;height:auto;border:0;"></td></tr>
  <tr><td style="padding:32px 32px 8px;">
    <h1 style="margin:0 0 10px;font-size:24px;line-height:1.25;font-weight:400;text-transform:uppercase;letter-spacing:1px;">{e(title)}</h1>
    <p style="margin:0;font-size:15px;line-height:1.55;color:#555555;">{e(lead)}</p>
  </td></tr>
  <tr><td style="padding:20px 32px 8px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
      <td align="center" style="background:#c6f05c;padding:22px 10px;">
        <div style="font-size:11px;letter-spacing:3px;text-transform:uppercase;color:#2b2b2b;margin-bottom:6px;">ваш код</div>
        <div style="font-size:38px;line-height:1;font-weight:700;letter-spacing:4px;color:#2b2b2b;font-family:'Courier New',Courier,monospace;">{digits}</div>
      </td></tr></table>
    <p style="margin:12px 0 0;font-size:13px;color:#777777;text-align:center;">Действует 10 минут</p>
  </td></tr>
  <tr><td style="padding:20px 32px 28px;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr>
      <td style="border-left:3px solid #2b2b2b;padding:4px 0 4px 14px;font-size:13px;line-height:1.55;color:#555555;">
        Никому не сообщайте код. Тренеры и менеджеры академии его не спрашивают.<br>
        Если вы ничего не запрашивали, просто удалите это письмо: без кода в аккаунт не войти
      </td></tr></table>
  </td></tr>
  <tr><td style="background:#2b2b2b;padding:22px 32px;font-size:12px;line-height:1.7;color:#bdbdbd;">
    <b style="color:#ffffff;">{e(c['SITE_NAME'])}</b> · {e(c.get('SITE_CITY', ''))}<br>
    {e(c.get('SITE_PHONE', ''))} · <a href="{e(site_url)}" style="color:#c6f05c;text-decoration:none;">{e(site_url.split('//')[-1].rstrip('/'))}</a>
  </td></tr>
</table>
<p style="font-family:Arial,sans-serif;font-size:11px;color:#9a9a9a;margin:14px 0 0;">Письмо отправлено автоматически, отвечать на него не нужно</p>
</td></tr></table></body></html>"""


def send_code(to_email: str, code: str, purpose: str) -> bool:
    c = current_app.config
    what = {"register": "подтверждения регистрации", "admin": "входа в панель управления"}.get(purpose, "входа")
    subject = f"{code} - код {what}"
    text = (f"Ваш код {what} на сайте {c['SITE_NAME']}: {code}\n\n"
            "Код действует 10 минут. Никому его не сообщайте, сотрудники академии его не спрашивают.\n"
            "Если вы ничего не запрашивали, просто удалите это письмо.")
    if c.get("MAIL_OUTBOX") is not None:  # режим проверок: письмо не уходит наружу
        c["MAIL_OUTBOX"].append({"to": to_email, "code": code, "purpose": purpose, "subject": subject,
                                 "html": _html(code, purpose, c, request.url_root)})
        return True
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((c["SITE_NAME"], c["SMTP_USER"]))
    msg["To"] = to_email
    msg.set_content(text)
    msg.add_alternative(_html(code, purpose, c, request.url_root), subtype="html")
    try:
        with smtplib.SMTP(c.get("SMTP_HOST") or "smtp.gmail.com", int(c.get("SMTP_PORT") or 587), timeout=10) as s:
            s.starttls(context=ssl.create_default_context())
            s.login(c["SMTP_USER"], c["SMTP_PASSWORD"])
            s.send_message(msg)
        return True
    except Exception:  # подробности ошибки не показываем посетителю
        current_app.logger.exception("mail send failed")
        return False
