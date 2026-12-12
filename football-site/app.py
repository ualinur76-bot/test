"""Сайт отбора в футбольную академию. Запуск: python app.py (разработка) или gunicorn (боевой)."""
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

import requests
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import db
from db import now_iso, q, x
from security import (check_csrf, clean_text, csrf_token, dec, enc, init_crypto,
                      normalize_phone, password_problem, rate_limit, valid_email)

BASE = os.path.dirname(os.path.abspath(__file__))
log = logging.getLogger("site")

from mailer import mail_on, send_code
from constants import AGE_GROUPS, CHANNELS, EXPERIENCE, PERMS, STATUSES


def load_env_file():
    path = os.path.join(BASE, ".env")
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


def create_app(test_config=None):
    load_env_file()
    db.configure()
    app = Flask(__name__, static_folder="static", template_folder="templates")
    on_vercel = bool(os.environ.get("VERCEL"))
    prod = on_vercel or os.environ.get("APP_ENV", "development") == "production"

    secret = os.environ.get("SECRET_KEY")
    data_key = os.environ.get("DATA_KEY")
    if prod and (not secret or not data_key or not os.environ.get("ADMIN_PATH")):
        raise RuntimeError("В боевом режиме обязательны SECRET_KEY, DATA_KEY и ADMIN_PATH (см. .env.example)")
    if on_vercel and not db.IS_PG:
        raise RuntimeError("На Vercel нужна база Postgres: добавьте DATABASE_URL (Neon) в Environment Variables")
    if not secret or not data_key:
        # Для разработки создаём ключи один раз и храним в .env
        secret = secret or secrets.token_urlsafe(48)
        from cryptography.fernet import Fernet
        data_key = data_key or Fernet.generate_key().decode()
        admin_path = os.environ.get("ADMIN_PATH") or "/p-" + secrets.token_urlsafe(12)
        with open(os.path.join(BASE, ".env"), "a", encoding="utf-8") as f:
            f.write(f"SECRET_KEY={secret}\nDATA_KEY={data_key}\nADMIN_PATH={admin_path}\n")
        os.environ.update(SECRET_KEY=secret, DATA_KEY=data_key, ADMIN_PATH=admin_path)

    app.config.update(
        SECRET_KEY=secret,
        DATABASE=os.environ.get("DATABASE_PATH", os.path.join(BASE, "instance", "site.db")),
        MAX_CONTENT_LENGTH=64 * 1024,           # большие запросы отбрасываем
        SESSION_COOKIE_HTTPONLY=True,           # JS не видит cookie сессии
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=prod,             # cookie только по HTTPS
        SESSION_COOKIE_NAME="__Host-s" if prod else "s",
        PERMANENT_SESSION_LIFETIME=timedelta(days=7),
        PREFERRED_URL_SCHEME="https" if prod else "http",
        GOOGLE_CLIENT_ID=os.environ.get("GOOGLE_CLIENT_ID", ""),
        SMTP_USER=os.environ.get("SMTP_USER", "").strip(),
        SMTP_PASSWORD=os.environ.get("SMTP_PASSWORD", "").replace(" ", ""),
        GOOGLE_CLIENT_SECRET=os.environ.get("GOOGLE_CLIENT_SECRET", ""),
        ADMIN_PATH="/" + os.environ["ADMIN_PATH"].strip("/"),
        ADMIN_EMAIL=os.environ.get("ADMIN_EMAIL", "").strip().lower(),
        SITE_NAME=os.environ.get("SITE_NAME", "Академия Старт"),
        SITE_CITY=os.environ.get("SITE_CITY", "Кызылорда"),
        SITE_PHONE=os.environ.get("SITE_PHONE", "+7 (700) 000-00-00"),
        SITE_WHATSAPP=os.environ.get("SITE_WHATSAPP", "77000000000"),
        SITE_TELEGRAM=os.environ.get("SITE_TELEGRAM", "start_academy"),
        PROD=prod,
    )
    if test_config:
        app.config.update(test_config)
    if on_vercel or os.environ.get("TRUST_PROXY") == "1":
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    init_crypto(os.environ["DATA_KEY"])
    db.init_db(app)
    _bootstrap_admin(app)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    # ---------- Общие проверки для каждого запроса ----------

    @app.before_request
    def before():
        check_csrf()
        g.user = None
        uid = session.get("uid")
        if uid:
            u = q("SELECT * FROM users WHERE id = ?", (uid,), one=True)
            # Сессия обнуляется, если пользователя заблокировали или сменился пароль
            if u and not u["is_blocked"] and session.get("ver") == _session_ver(u):
                g.user = u
            else:
                session.clear()

    @app.after_request
    def headers(resp):
        h = resp.headers
        h["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: https://images.unsplash.com; "
            "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'self'; object-src 'none'; upgrade-insecure-requests"
        )
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "strict-origin-when-cross-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        if app.config["PROD"]:
            h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        if request.path.startswith("/static/"):
            h["Cache-Control"] = "public, max-age=604800"
        elif g.get("user") or request.path.startswith(("/account", "/login", "/register")):
            h["Cache-Control"] = "no-store"
        h.pop("Server", None)
        if (request.method == "GET" and resp.status_code == 200
                and request.endpoint in TRACKED_PAGES):
            track_visit(request.path)
        return resp

    _ver_cache = {}

    @app.url_defaults
    def static_version(endpoint, values):
        """Добавляет к адресу стилей и скриптов отпечаток содержимого (?v=...).
        Файл изменился: адрес изменился, и браузер с сервером Vercel сразу берут новую версию."""
        if endpoint not in ("static", "admin.asset"):
            return
        name = values.get("filename") or values.get("name")
        if not name:
            return
        folder = app.static_folder if endpoint == "static" else os.path.join(BASE, "admin_assets")
        path = os.path.join(folder, name)
        if path not in _ver_cache:
            try:
                with open(path, "rb") as f:
                    _ver_cache[path] = hashlib.sha256(f.read()).hexdigest()[:10]
            except OSError:
                _ver_cache[path] = ""
        if _ver_cache[path]:
            values["v"] = _ver_cache[path]

    @app.template_filter("tel")
    def tel(v):
        return "+" + "".join(ch for ch in v if ch.isdigit())

    @app.context_processor
    def ctx():
        u = g.get("user")
        panel = bool(u and (u["role"] == "admin" or (u["perms"] or "")))
        nxt = safe_next(request.args.get("next")) if request else None
        return dict(csrf_token=csrf_token, cfg=app.config, user=u, panel=panel, nxt=nxt,
                    AGE_GROUPS=AGE_GROUPS, STATUSES=STATUSES,
                    google_on=bool(app.config["GOOGLE_CLIENT_ID"]), code_on=mail_on())

    # ---------- Публичные страницы ----------

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/policy")
    def policy():
        return render_template("policy.html")

    @app.get("/consent")
    def consent():
        return render_template("consent.html")

    @app.get("/robots.txt")
    def robots():
        # Адрес админки здесь НЕ упоминаем: robots.txt читают и хакеры
        body = "User-agent: *\nDisallow: /account\nDisallow: /login\nDisallow: /register\n"
        return app.response_class(body, mimetype="text/plain")

    # ---------- Заявка на отбор ----------

    @app.post("/api/apply")
    @rate_limit("apply", 10, 600)
    def api_apply():
        data = request.get_json(silent=True) or {}
        if data.get("website"):  # скрытое поле-ловушка для ботов
            return jsonify(ok=True)
        if not g.user:  # записаться можно только с аккаунтом
            return jsonify(ok=False, need_login=True, error="Чтобы записаться, войдите или создайте аккаунт"), 401
        if not data.get("consent"):
            return jsonify(ok=False, error="Отметьте согласие на обработку данных"), 400
        phone = normalize_phone(data.get("phone", ""))
        if not phone:
            return jsonify(ok=False, error="Проверьте номер телефона"), 400
        child = clean_text(data.get("child_name", ""), 60) or "Не указано"
        age = data.get("age") if data.get("age") in AGE_GROUPS else "unknown"
        exp = data.get("experience") if data.get("experience") in EXPERIENCE else ""
        channel = data.get("channel") if data.get("channel") in CHANNELS else "call"
        source = data.get("source") if data.get("source") in ("quiz", "hero", "final", "card") else "site"
        ts = now_iso()
        app_id = x(
            "INSERT INTO applications (user_id, child_name_enc, phone_enc, age_group, experience,"
            " channel, source, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (g.user["id"] if g.user else None, enc(child), enc(phone), age, exp, channel, source, ts, ts),
        )
        # Анонимные заявки привязываем к аккаунту, если человек потом зарегистрируется
        mine = session.get("apps", [])[-5:]
        session["apps"] = mine + [app_id]
        return jsonify(ok=True, logged_in=bool(g.user))

    @app.post("/api/ping")
    @rate_limit("ping", 4, 120)
    def api_ping():
        """Сигнал «я на сайте» раз в минуту: так панель видит, сколько людей онлайн."""
        now = time.time()
        if now - session.get("_ping", 0) >= 50:
            session["_ping"] = now
            track_visit("_ping")
        return ("", 204)

    # ---------- Приглашение помощника в команду ----------

    def _invite_by_token(token):
        if not token or len(token) > 100:
            return None
        th = hashlib.sha256(token.encode()).hexdigest()
        inv = q("SELECT * FROM invites WHERE token_hash = ?", (th,), one=True)
        if not inv or inv["used_at"] or inv["expires_at"] < now_iso():
            return None
        return inv

    def _accept_invite(inv, user):
        x("UPDATE users SET perms = ? WHERE id = ?", (inv["perms"], user["id"]))
        x("UPDATE invites SET used_at = ? WHERE id = ?", (now_iso(), inv["id"]))
        audit(user["id"], "staff_joined", inv["perms"])

    @app.route("/invite/<token>", methods=["GET", "POST"])
    @rate_limit("invite", 20, 600)
    def invite(token):
        inv = _invite_by_token(token)
        if not inv:
            abort(404)
        if g.user:
            if g.user["email"].lower() != inv["email"].lower():
                flash(f"Приглашение для {inv['email']}. Выйдите и войдите под этой почтой", "error")
                return redirect(url_for("account"))
            if g.user["role"] != "admin":
                _accept_invite(inv, g.user)
            return redirect(app.config["ADMIN_PATH"] + "/")
        existing = q("SELECT id FROM users WHERE email = ?", (inv["email"],), one=True)
        if existing:
            flash("Войдите в свой аккаунт, и приглашение примется само", "ok")
            return redirect(url_for("login", next=f"/invite/{token}"))
        if request.method == "POST":
            name = clean_text(request.form.get("name"), 80)
            pw = request.form.get("password", "")
            err = "Укажите имя" if not name else password_problem(pw)
            if err:
                flash(err, "error")
            elif mail_on():
                payload = enc(json.dumps({"name": form["name"]}))
                return _start_code(form["email"], "register", payload, request.args.get("next"))
            else:
                uid = x("INSERT INTO users (email, name, password_hash, created_at) VALUES (?,?,?,?)",
                        (inv["email"], name, generate_password_hash(pw, "scrypt"), now_iso()))
                u = q("SELECT * FROM users WHERE id = ?", (uid,), one=True)
                _accept_invite(inv, u)
                _login(q("SELECT * FROM users WHERE id = ?", (uid,), one=True))
                return redirect(app.config["ADMIN_PATH"] + "/")
        labels = [PERMS[p] for p in inv["perms"].split(",") if p in PERMS]
        return render_template("invite.html", inv=inv, labels=labels)

    # ---------- Регистрация и вход ----------

    @app.route("/register", methods=["GET", "POST"])
    @rate_limit("register", 10, 3600, post_only=True)
    def register():
        if g.user:
            return redirect(url_for("account"))
        form = {}
        if request.method == "POST":
            form = {"email": clean_text(request.form.get("email"), 254).lower(),
                    "name": clean_text(request.form.get("name"), 80)}
            pw = request.form.get("password", "")
            err = None
            if not form["name"] and not form["email"]:
                err = "Заполните имя и почту"
            elif not form["name"]:
                err = "Напишите ваше имя"
            elif not form["email"]:
                err = "Напишите почту, на неё придёт код"
            elif not valid_email(form["email"]):
                err = "В почте ошибка. Пример: name@gmail.com"
            elif not request.form.get("consent"):
                err = "Отметьте согласие на обработку данных"
            elif not mail_on():
                err = password_problem(pw)
            if not err and q("SELECT 1 FROM users WHERE email = ?", (form["email"],), one=True):
                err = "Аккаунт с этой почтой уже есть. Войдите"
            if err:
                flash(err, "error")
            elif mail_on():
                payload = enc(json.dumps({"name": form["name"]}))
                return _start_code(form["email"], "register", payload, request.args.get("next"))
            else:
                uid = x("INSERT INTO users (email, name, password_hash, created_at) VALUES (?,?,?,?)",
                        (form["email"], form["name"], generate_password_hash(pw, "scrypt"), now_iso()))
                audit(uid, "register", "email")
                _login(q("SELECT * FROM users WHERE id = ?", (uid,), one=True))
                return redirect(safe_next(request.args.get("next")) or url_for("account"))
        return render_template("register.html", form=form)

    @app.route("/login/code", methods=["GET", "POST"])
    @rate_limit("login_code", 10, 600, post_only=True)
    def login_code():
        if g.user:
            return redirect(url_for("account"))
        if not mail_on():
            return redirect(url_for("login"))
        email = ""
        if request.method == "POST":
            email = clean_text(request.form.get("email"), 254).lower()
            u = q("SELECT * FROM users WHERE email = ?", (email,), one=True) if valid_email(email) else None
            if not email:
                flash("Напишите почту, на неё придёт код", "error")
            elif not valid_email(email):
                flash("В почте ошибка. Пример: name@gmail.com", "error")
            elif not u:
                flash(f"Аккаунта с почтой {email} нет. Зарегистрируйтесь: это займёт 10 секунд", "error")
                return redirect(url_for("register", next=safe_next(request.args.get("next"))))
            elif u["is_blocked"]:
                time.sleep(0.3)
                flash("Вход для этого аккаунта закрыт. Позвоните нам", "error")
            else:
                return _start_code(email, "login", "", request.args.get("next"))
        return render_template("login_code.html", email=email)

    @app.route("/verify", methods=["GET", "POST"])
    @rate_limit("verify", 20, 600, post_only=True)
    def verify():
        cid = session.get("code_id")
        row = q("SELECT * FROM email_codes WHERE id = ?", (cid,), one=True) if cid else None
        if not row or row["expires_at"] < now_iso():
            session.pop("code_id", None)
            flash("Код устарел. Запросите новый", "error")
            return redirect(url_for("login"))
        if request.method == "POST":
            if request.form.get("resend"):
                wait = _wait_left(row["created_at"])
                if wait:
                    flash(f"Новый код можно запросить через {wait} сек", "error")
                else:
                    return _start_code(row["email"], row["purpose"], row["payload"], session.get("code_next"))
            else:
                code = re.sub(r"\D", "", request.form.get("code", ""))[:6]
                if row["attempts"] >= 5:
                    x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (row["id"],))
                    session.pop("code_id", None)
                    flash("Слишком много ошибок. Запросите новый код", "error")
                    return redirect(url_for("login"))
                if len(code) == 6 and secrets.compare_digest(_code_hash(row["id"], code), row["code_hash"]):
                    return _finish_code(row)
                x("UPDATE email_codes SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
                time.sleep(0.3)
                left = 4 - row["attempts"]
                flash(f"Неверный код. Осталось попыток: {left}" if left > 0 else "Неверный код. Запросите новый", "error")
        return render_template("verify.html", email=_mask_email(row["email"]), purpose=row["purpose"],
                               wait=_wait_left(row["created_at"]))

    def _start_code(email, purpose, payload, nxt):
        # не больше 5 писем на один адрес за час: защита от рассылки спама нашими руками
        sent = q("SELECT COUNT(*) AS n FROM email_codes WHERE email = ? AND created_at > ?",
                 (email, _ago(3600)), one=True)["n"]
        if sent >= 5:
            flash("Слишком много писем на этот адрес. Попробуйте через час", "error")
            return redirect(url_for("login"))
        # старые записи храним час, чтобы работал лимит писем, потом удаляем
        x("DELETE FROM email_codes WHERE created_at < ?", (_ago(3600),))
        code = f"{secrets.randbelow(1_000_000):06d}"
        exp = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        cid = x("INSERT INTO email_codes (email, purpose, code_hash, payload, created_at, expires_at) VALUES (?,?,?,?,?,?)",
                (email, purpose, "-", payload, now_iso(), exp))
        x("UPDATE email_codes SET code_hash = ? WHERE id = ?", (_code_hash(cid, code), cid))
        if not send_code(email, code, purpose):
            x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (cid,))
            flash("Не получилось отправить письмо. Попробуйте позже или войдите через Google", "error")
            return redirect(url_for("register" if purpose == "register" else "login"))
        old = session.get("code_id")
        if old and old != cid:
            x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (old,))
        session["code_id"] = cid
        session["code_next"] = safe_next(nxt) or ""
        flash("Код отправлен. Проверьте почту и папку «Спам»", "ok")
        return redirect(url_for("verify"))

    def _finish_code(row):
        x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (row["id"],))
        nxt = session.get("code_next") or ""
        session.pop("code_id", None)
        if row["purpose"] == "register":
            if q("SELECT 1 AS one FROM users WHERE email = ?", (row["email"],), one=True):
                flash("Аккаунт с этой почтой уже есть. Войдите", "error")
                return redirect(url_for("login"))
            data = json.loads(dec(row["payload"]))
            uid = x("INSERT INTO users (email, name, password_hash, created_at) VALUES (?,?,?,?)",
                    (row["email"], data["name"], None, now_iso()))
            audit(uid, "register", "email+code")
        else:
            u = q("SELECT * FROM users WHERE email = ?", (row["email"],), one=True)
            if not u or u["is_blocked"]:
                flash("Вход для этого аккаунта закрыт", "error")
                return redirect(url_for("login"))
            uid = u["id"]
            x("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (uid,))
            audit(uid, "login", "code")
        _login(q("SELECT * FROM users WHERE id = ?", (uid,), one=True))
        return redirect(nxt or url_for("account"))

    @app.route("/login", methods=["GET", "POST"])
    @rate_limit("login", 10, 300, post_only=True)
    def login():
        if g.user:
            return redirect(url_for("account"))
        email = ""
        if request.method == "POST":
            email = clean_text(request.form.get("email"), 254).lower()
            pw = request.form.get("password", "")
            if not email or not pw:
                flash("Введите почту и пароль", "error")
                return render_template("login.html", email=email)
            u = q("SELECT * FROM users WHERE email = ?", (email,), one=True)
            now = datetime.now(timezone.utc)
            if u and u["locked_until"] and u["locked_until"] > now.strftime("%Y-%m-%d %H:%M:%S"):
                flash("Слишком много попыток. Попробуйте через 15 минут", "error")
            elif u and u["password_hash"] and not u["is_blocked"] and check_password_hash(u["password_hash"], pw):
                x("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (u["id"],))
                audit(u["id"], "login", "password")
                _login(u)
                return redirect(safe_next(request.args.get("next")) or url_for("account"))
            else:
                if not u:
                    # Одинаковое время ответа, чтобы нельзя было угадать, есть ли такая почта
                    check_password_hash(DUMMY_HASH, pw)
                else:
                    fails = u["failed_logins"] + 1
                    lock = (now + timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S") if fails >= 5 else None
                    x("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                      (0 if lock else fails, lock, u["id"]))
                    audit(u["id"], "login_failed", "lock" if lock else str(fails))
                time.sleep(0.3)
                flash("Неверная почта или пароль", "error")
        if mail_on() and request.method == "GET" and not request.args.get("pw"):
            return render_template("login_code.html", email="")
        return render_template("login.html", email=email)

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    # ---------- Вход через Google (OAuth 2.0 + OpenID Connect, PKCE) ----------

    @app.get("/auth/google")
    @rate_limit("google", 20, 300)
    def google_start():
        if not app.config["GOOGLE_CLIENT_ID"]:
            abort(404)
        verifier = secrets.token_urlsafe(64)
        session["g_state"] = secrets.token_urlsafe(24)
        session["g_nonce"] = secrets.token_urlsafe(24)
        session["g_verifier"] = verifier
        # со страницы «Вход» новый аккаунт не создаём, только со страницы «Регистрация»
        session["g_mode"] = "register" if request.args.get("mode") == "register" else "login"
        session["g_next"] = safe_next(request.args.get("next")) or ""
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = dict(
            client_id=app.config["GOOGLE_CLIENT_ID"], response_type="code",
            scope="openid email profile", redirect_uri=url_for("google_cb", _external=True),
            state=session["g_state"], nonce=session["g_nonce"], code_challenge=challenge,
            code_challenge_method="S256", prompt="select_account",
        )
        return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params))

    @app.get("/auth/google/callback")
    @rate_limit("google", 20, 300)
    def google_cb():
        state = session.pop("g_state", None)
        nonce = session.pop("g_nonce", None)
        verifier = session.pop("g_verifier", None)
        mode = session.pop("g_mode", "login")
        g_next = session.pop("g_next", "")
        back = {"next": g_next} if g_next else {}
        if not state or not secrets.compare_digest(state, request.args.get("state", "")):
            abort(400)
        code = request.args.get("code")
        if not code:
            flash("Вход через Google отменён", "error")
            return redirect(url_for("login"))
        try:
            tok = requests.post("https://oauth2.googleapis.com/token", timeout=10, data=dict(
                code=code, client_id=app.config["GOOGLE_CLIENT_ID"],
                client_secret=app.config["GOOGLE_CLIENT_SECRET"],
                redirect_uri=url_for("google_cb", _external=True),
                grant_type="authorization_code", code_verifier=verifier,
            )).json()
            claims = verify_google_id_token(tok["id_token"], app.config["GOOGLE_CLIENT_ID"], nonce)
        except Exception as e:  # noqa: BLE001
            log.warning("google login failed: %s", type(e).__name__)
            flash("Не получилось войти через Google. Попробуйте ещё раз", "error")
            return redirect(url_for("login"))
        sub, email = claims["sub"], claims["email"].lower()
        if mode == "register" and q("SELECT 1 AS one FROM users WHERE google_sub = ? OR email = ?", (sub, email), one=True):
            flash(f"Аккаунт с почтой {email} уже есть. Войдите через Google", "error")
            return redirect(url_for("login", **back))
        u = q("SELECT * FROM users WHERE google_sub = ?", (sub,), one=True)
        if not u:
            u = q("SELECT * FROM users WHERE email = ?", (email,), one=True)
            if u:
                # Почта при регистрации паролем не подтверждалась. Google подтвердил, что почта
                # принадлежит этому человеку, поэтому чужой пароль на этой почте сбрасываем.
                x("UPDATE users SET google_sub = ?, password_hash = NULL WHERE id = ?", (sub, u["id"]))
                if u["password_hash"]:
                    flash("Вход по паролю для этой почты отключён, входите через Google", "ok")
            elif mode != "register":
                flash(f"Аккаунта с почтой {email} нет. Зарегистрируйтесь: это займёт 10 секунд", "error")
                return redirect(url_for("register", **back))
            else:
                uid = x("INSERT INTO users (email, name, google_sub, created_at) VALUES (?,?,?,?)",
                        (email, clean_text(claims.get("name", ""), 80), sub, now_iso()))
                audit(uid, "register", "google")
            u = q("SELECT * FROM users WHERE google_sub = ?", (sub,), one=True)
        if u["is_blocked"]:
            flash("Аккаунт заблокирован. Напишите нам", "error")
            return redirect(url_for("login"))
        # Первый администратор: владелец входит через Google с почтой из ADMIN_EMAIL
        if app.config["ADMIN_EMAIL"] and email == app.config["ADMIN_EMAIL"] and u["role"] != "admin":
            x("UPDATE users SET role = 'admin' WHERE id = ?", (u["id"],))
            audit(u["id"], "admin_granted", "ADMIN_EMAIL")
            u = q("SELECT * FROM users WHERE id = ?", (u["id"],), one=True)
        audit(u["id"], "login", "google")
        _login(u)
        return redirect(g_next or url_for("account"))

    # ---------- Личный кабинет ----------

    @app.get("/account")
    def account():
        if not g.user:
            return redirect(url_for("login", next="/account"))
        rows = q("SELECT * FROM applications WHERE user_id = ? ORDER BY id DESC", (g.user["id"],))
        apps = [dict(id=r["id"], child=dec(r["child_name_enc"]), age=AGE_GROUPS.get(r["age_group"], "Не указан"),
                     exp=EXPERIENCE.get(r["experience"], "Не указан"), phone=pretty_phone(dec(r["phone_enc"])),
                     channel=CHANNELS.get(r["channel"], "Звонок"), status=r["status"],
                     created=r["created_at"][:16], updated=r["updated_at"][:16]) for r in rows]
        return render_template("account.html", apps=apps)

    @app.post("/account/apps/<int:app_id>/delete")
    @rate_limit("app_delete", 20, 600)
    def delete_my_application(app_id):
        """Родитель удаляет свою заявку. Чужую удалить нельзя: проверяем владельца."""
        if not g.user:
            abort(403)
        r = q("SELECT id FROM applications WHERE id = ? AND user_id = ?", (app_id, g.user["id"]), one=True)
        if not r:
            abort(404)
        x("DELETE FROM applications WHERE id = ? AND user_id = ?", (app_id, g.user["id"]))
        audit(g.user["id"], "app_deleted_by_parent", f"#{app_id}")
        flash(f"Заявка №{app_id} удалена", "ok")
        return redirect(url_for("account"))

    # ---------- Ошибки без технических подробностей ----------

    for code, text in {400: "Запрос не прошёл проверку. Обновите страницу",
                       403: "Нет доступа", 404: "Такой страницы нет",
                       413: "Слишком большой запрос",
                       429: "Слишком много попыток. Подождите несколько минут",
                       500: "Что-то пошло не так. Мы уже разбираемся"}.items():
        def handler(e, code=code, text=text):
            if request.path.startswith("/api/"):
                return jsonify(ok=False, error=text), code
            return render_template("error.html", code=code, text=text), code
        app.register_error_handler(code, handler)

    from admin import admin_bp
    app.register_blueprint(admin_bp, url_prefix=app.config["ADMIN_PATH"])
    return app


# ---------- Вспомогательное ----------

def _bootstrap_admin(app):
    """Первый админ из переменных ADMIN_EMAIL и ADMIN_PASSWORD (удобно на Vercel).
    Срабатывает, только пока в базе нет ни одного администратора."""
    email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
    pw = os.environ.get("ADMIN_PASSWORD", "")
    if not (email and pw):
        return
    with app.app_context():
        if q("SELECT 1 AS one FROM users WHERE role = 'admin'", one=True):
            return
        if not valid_email(email) or password_problem(pw):
            log.warning("ADMIN_PASSWORD слишком простой или ADMIN_EMAIL неверный: админ не создан")
            return
        h = generate_password_hash(pw, "scrypt")
        u = q("SELECT id FROM users WHERE email = ?", (email,), one=True)
        if u:
            x("UPDATE users SET role = 'admin', password_hash = ?, is_blocked = 0 WHERE id = ?", (h, u["id"]))
        else:
            x("INSERT INTO users (email, name, password_hash, role, created_at) VALUES (?,?,?,?,?)",
              (email, "Администратор", h, "admin", now_iso()))
        log.info("Администратор создан из ADMIN_EMAIL")

DUMMY_HASH = generate_password_hash("dummy-password-for-timing", "scrypt")


app_flags = {}
TRACKED_PAGES = {"index", "policy", "consent", "login", "register", "account"}
BOT_RE = re.compile(r"bot|crawl|spider|slurp|preview|monitor|headless|python|curl|wget", re.I)
SOURCES = {"instagram": "Instagram", "google": "Google", "yandex": "Яндекс", "2gis": "2ГИС",
           "whatsapp": "WhatsApp", "wa.me": "WhatsApp", "t.me": "Telegram", "telegram": "Telegram",
           "facebook": "Facebook", "tiktok": "TikTok", "youtube": "YouTube", "vk.com": "ВКонтакте"}


def track_visit(path):
    """Обезличенный учёт посещения. IP и cookie не сохраняются: отпечаток меняется каждые сутки."""
    try:
        ua = request.headers.get("User-Agent", "")[:300]
        if not ua or BOT_RE.search(ua):
            return
        now = time.time()
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        raw = f"{os.environ.get('SECRET_KEY', '')}:{request.remote_addr}:{ua}:{day}"
        vhash = hashlib.sha256(raw.encode()).hexdigest()[:16]
        device = "mobile" if re.search(r"Mobi|Android|iPhone|iPad", ua) else "desktop"
        source = ""
        if path != "_ping":
            utm = (request.args.get("utm_source") or "").lower()[:40]
            ref = (request.referrer or "").lower()
            host = re.sub(r"^https?://(www\.)?", "", ref).split("/")[0]
            text = utm or host
            if text and host != request.host.lower():
                source = next((v for k, v in SOURCES.items() if k in text), text[:40])
            elif not ref and not utm:
                source = "Прямой заход"
        if secrets.randbelow(200) == 0:
            x("DELETE FROM visits WHERE ts < ?", (now - 120 * 86400,))
        # Защита от засорения базы: одна запись на человека и страницу раз в 5 минут
        if q("SELECT 1 AS one FROM visits WHERE vhash = ? AND path = ? AND ts > ? LIMIT 1",
             (vhash, path[:80], now - 300), one=True):
            return
        # и не больше 20 000 записей в сутки (при атаке учёт просто приостанавливается)
        if secrets.randbelow(25) == 0 and q("SELECT COUNT(*) AS n FROM visits WHERE day = ?", (day,), one=True)["n"] > 20000:
            app_flags["visits_paused_day"] = day
        if app_flags.get("visits_paused_day") == day:
            return
        x("INSERT INTO visits (ts, day, vhash, path, device, source) VALUES (?,?,?,?,?,?)",
          (now, day, vhash, path[:80], device, source))
    except Exception as e:  # noqa: BLE001  учёт никогда не ломает страницу
        log.warning("visit tracking failed: %s", type(e).__name__)


def _ago(seconds):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


RESEND_WAIT = 30  # секунд до повторной отправки кода


def _wait_left(created_at):
    """Сколько секунд ещё ждать до повторной отправки кода (0, если уже можно)."""
    sent = datetime.strptime(created_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    left = RESEND_WAIT - (datetime.now(timezone.utc) - sent).total_seconds()
    return max(0, int(left + 0.999))


def _code_hash(cid, code):
    key = current_app_secret()
    return hashlib.sha256(f"{key}:{cid}:{code}".encode()).hexdigest()


def current_app_secret():
    from flask import current_app
    return current_app.config["SECRET_KEY"]  # код привязан к секрету сайта: по базе его не подобрать


def _mask_email(e):
    name, _, dom = e.partition("@")
    return (name[:2] + "***" if len(name) > 2 else name[:1] + "***") + "@" + dom


def safe_next(nxt):
    """Возврат только на страницы этого сайта (защита от фишинговых ссылок)."""
    nxt = (nxt or "")[:200]
    if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        return nxt
    return None


def pretty_phone(p):
    d = "".join(ch for ch in p if ch.isdigit())
    if len(d) == 11:
        return f"+{d[0]} {d[1:4]} {d[4:7]} {d[7:9]} {d[9:]}"
    return p


def _session_ver(u):
    """Отпечаток пароля и роли: при их смене все старые сессии становятся недействительными."""
    raw = f"{u['id']}:{u['password_hash'] or ''}:{u['role']}:{u['google_sub'] or ''}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _login(u):
    pending = session.get("apps", [])
    session.clear()  # новая сессия после входа (защита от фиксации сессии)
    session.permanent = True
    session["uid"] = u["id"]
    session["ver"] = _session_ver(u)
    x("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso(), u["id"]))
    for app_id in pending[-5:]:
        x("UPDATE applications SET user_id = ? WHERE id = ? AND user_id IS NULL", (u["id"], int(app_id)))


def audit(user_id, action, details=""):
    x("INSERT INTO audit_log (user_id, action, details, ip, created_at) VALUES (?,?,?,?,?)",
      (user_id, action, details[:300], request.remote_addr or "", now_iso()))


_JWKS = {"keys": None, "at": 0}


def _b64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify_google_id_token(id_token, client_id, nonce):
    """Проверка подписи токена Google по их публичным ключам (RS256)."""
    head_b64, body_b64, sig_b64 = id_token.split(".")
    header = json.loads(_b64(head_b64))
    if header.get("alg") != "RS256":
        raise ValueError("alg")
    if not _JWKS["keys"] or time.time() - _JWKS["at"] > 3600:
        _JWKS["keys"] = requests.get("https://www.googleapis.com/oauth2/v3/certs", timeout=10).json()["keys"]
        _JWKS["at"] = time.time()
    jwk = next(k for k in _JWKS["keys"] if k["kid"] == header["kid"])
    pub = rsa.RSAPublicNumbers(int.from_bytes(_b64(jwk["e"]), "big"),
                               int.from_bytes(_b64(jwk["n"]), "big")).public_key()
    pub.verify(_b64(sig_b64), f"{head_b64}.{body_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
    c = json.loads(_b64(body_b64))
    if c["iss"] not in ("accounts.google.com", "https://accounts.google.com"):
        raise ValueError("iss")
    if c["aud"] != client_id or c["exp"] < time.time() or c.get("nonce") != nonce:
        raise ValueError("claims")
    if not c.get("email_verified"):
        raise ValueError("email not verified")
    return c


def _setup_error_app(err):
    """Если сайт не настроен, вместо ошибки 500 показываем, чего не хватает.
    Значения переменных не показываются, только их имена."""
    need = ["SECRET_KEY", "DATA_KEY", "ADMIN_PATH"]
    missing = [k for k in need if not os.environ.get(k)]
    if not (os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")):
        missing.append("DATABASE_URL (подключите Neon: Storage → Create Database → Neon → Connect Project)")
    if missing:
        msg = "Не хватает переменных в Vercel → Settings → Environment Variables:"
        items = missing
    else:
        msg = "Переменные на месте, но сайт не запустился. Тип ошибки:"
        items = [type(err).__name__ + ": " + str(err)[:200].replace(os.environ.get("DATABASE_URL", "\x00"), "***")]
    log.error("SETUP ERROR: %s %s", msg, items)
    fallback = Flask(__name__)

    @fallback.route("/", defaults={"path": ""})
    @fallback.route("/<path:path>")
    def setup_needed(path):
        lis = "".join(f"<li>{k}</li>" for k in items)
        html = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'>"
                "<title>Сайт настраивается</title><body style='font-family:sans-serif;max-width:640px;"
                "margin:60px auto;padding:0 20px;line-height:1.5'><h1>Сайт ещё не настроен</h1>"
                f"<p>{msg}</p><ul>{lis}</ul><p>После добавления: Deployments → ⋯ → Redeploy</p>")
        return html, 503, {"Cache-Control": "no-store"}
    return fallback


def _make_app():
    try:
        return create_app()
    except Exception as e:  # noqa: BLE001
        if not os.environ.get("VERCEL"):
            raise
        return _setup_error_app(e)


# Vercel ищет строку "app = ..." на верхнем уровне файла, поэтому она без отступа
app = _make_app()

if __name__ == "__main__":
    print("Сайт:   http://127.0.0.1:5000")
    print("Админка: http://127.0.0.1:5000" + app.config["ADMIN_PATH"])
    app.run(debug=False, port=int(os.environ.get("PORT", 5000)))
