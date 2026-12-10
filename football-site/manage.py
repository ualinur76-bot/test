"""Служебные команды.
  python manage.py make-admin почта@пример.kz   сделать пользователя администратором (создаст, если нет)
  python manage.py reset-2fa почта@пример.kz    сбросить Google Authenticator (если потеряли телефон)
  python manage.py admin-url                    показать секретный адрес админки
  python manage.py demo                         заполнить базу тестовыми заявками
"""
import getpass
import random
import sys
from datetime import datetime, timedelta, timezone

from werkzeug.security import generate_password_hash

from app import create_app
from db import now_iso, q, x
from security import enc, password_problem, valid_email


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return
    app = create_app()
    cmd = sys.argv[1]
    with app.app_context():
        if cmd == "admin-url":
            print("Админка:", app.config["ADMIN_PATH"])
        elif cmd == "make-admin":
            email = sys.argv[2].lower() if len(sys.argv) > 2 else input("Почта: ").strip().lower()
            if not valid_email(email):
                sys.exit("Неверная почта")
            u = q("SELECT * FROM users WHERE email = ?", (email,), one=True)
            if not u:
                pw = getpass.getpass("Пароль (от 10 символов, буквы и цифры): ")
                if password_problem(pw):
                    sys.exit(password_problem(pw))
                x("INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?,?,?,?,?)",
                  (email, "Администратор", generate_password_hash(pw, "scrypt"), "admin", now_iso()))
            else:
                x("UPDATE users SET role = 'admin' WHERE id = ?", (u["id"],))
            print("Готово. Войдите на сайте и откройте", app.config["ADMIN_PATH"])
        elif cmd == "reset-2fa":
            x("UPDATE users SET totp_secret_enc = NULL, totp_last_step = 0 WHERE email = ?", (sys.argv[2].lower(),))
            print("2FA сброшена. При входе в админку настройте заново")
        elif cmd == "demo":
            names = ["Алихан", "Нурсултан", "Тимур", "Дамир", "Арсен", "Ерасыл", "Мирас", "Айбар", "Санжар", "Даниял"]
            st = ["new"] * 5 + ["called", "invited", "invited", "passed", "passed", "not_passed"]
            for i in range(60):
                ts = (datetime.now(timezone.utc) - timedelta(days=random.randint(0, 13), hours=random.randint(0, 20)))
                ts = ts.strftime("%Y-%m-%d %H:%M:%S")
                x("INSERT INTO applications (child_name_enc, phone_enc, age_group, experience, channel, source,"
                  " status, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                  (enc(random.choice(names)), enc("+7700%07d" % random.randint(0, 9999999)),
                   random.choice(["u8", "u11", "u14", "u16"]), random.choice(["none", "yard", "section", "team"]),
                   random.choice(["call", "whatsapp", "telegram"]), random.choice(["quiz", "hero", "final"]),
                   random.choice(st), ts, ts))
            print("Добавлено 60 тестовых заявок")
        else:
            print(__doc__)


if __name__ == "__main__":
    main()
