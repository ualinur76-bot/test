"""Панель управления. Адрес задаётся в .env (ADMIN_PATH) и нигде на сайте не упоминается.
Всем, у кого нет доступа, отвечает 404, будто страницы не существует.
Владелец (role=admin) может всё. Помощники видят только то, что им разрешил владелец.
Вход в панель: аккаунт + код из Google Authenticator."""
import csv
import hashlib
import io
import os
import re
import secrets
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify,
                   redirect, render_template, request, send_from_directory,
                   session, url_for)

from constants import (AGE_GROUPS, CHANNELS, EXPERIENCE, PERM_PRESETS, PERMS,
                       STATUSES)
from db import now_iso, q, x
from mailer import mail_on, send_code
from werkzeug.security import check_password_hash

from security import (csv_safe, dec, enc, rate_limit, totp_new_secret,
                      totp_verify, valid_email)

admin_bp = Blueprint("admin", __name__)
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_assets")
TWO_FA_TTL = 8 * 3600      # код 2FA спрашиваем раз в 8 часов
IDLE_TTL = 30 * 60         # 30 минут бездействия: код снова
INVITE_TTL_H = 72


ACTIONS = {
    "login": "Вход", "login_failed": "Неудачный вход", "register": "Регистрация",
    "admin_login": "Вход в панель", "admin_2fa_failed": "Неверный код панели", "2fa_enabled": "Включена защита входа",
    "app_status": "Статус заявки", "app_note": "Заметка к заявке", "app_deleted": "Заявка удалена",
    "export_csv": "Скачаны заявки", "user_block": "Блокировка", "user_unblock": "Разблокировка",
    "staff_invited": "Приглашение в команду", "staff_joined": "Помощник принял приглашение",
    "staff_perms": "Изменены права", "staff_removed": "Убран из команды", "invite_cancelled": "Приглашение отменено",
    "admin_granted": "Выданы права владельца", "account_deleted": "Аккаунт удалён",
    "security_check": "Проверка безопасности", "app_deleted_by_parent": "Родитель удалил заявку",
}


def perms_of(u):
    if not u:
        return set()
    if u["role"] == "admin":
        return set(PERMS) | {"owner"}
    return {p for p in (u["perms"] or "").split(",") if p in PERMS}


def need(perm):
    """Доступ к разделу только с нужным правом."""
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if perm not in g.perms:
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def _audit(action, details=""):
    x("INSERT INTO audit_log (user_id, action, details, ip, created_at) VALUES (?,?,?,?,?)",
      (g.user["id"], action, details[:300], request.remote_addr or "", now_iso()))


@admin_bp.before_request
def guard():
    allow = os.environ.get("ADMIN_IP_ALLOWLIST", "").strip()
    if allow and request.remote_addr not in {a.strip() for a in allow.split(",")}:
        abort(404)
    g.perms = perms_of(g.user)
    if not g.perms:
        abort(404)  # не выдаём даже факт существования панели
    now = time.time()
    if now - session.get("adm_seen", now) > IDLE_TTL:
        session.pop("adm_2fa", None)
    session["adm_seen"] = now
    if request.endpoint in ("admin.two_fa", "admin.setup_2fa", "admin.confirm", "admin.confirm_mail", "admin.asset"):
        return
    if now - session.get("adm_2fa", 0) <= TWO_FA_TTL:
        return
    # Способ подтверждения: пароль (по умолчанию) или код из Google Authenticator (ADMIN_2FA=totp).
    # У аккаунта без пароля (вход только через Google) всегда спрашивается код.
    mode = _confirm_mode(g.user)
    if mode == "email":
        return redirect(url_for("admin.confirm_mail"))
    if mode == "password":
        return redirect(url_for("admin.confirm"))
    if not g.user["totp_secret_enc"]:
        return redirect(url_for("admin.setup_2fa"))
    return redirect(url_for("admin.two_fa"))


def _confirm_mode(u):
    """totp, если явно включён ADMIN_2FA=totp; иначе код на почту, если почта настроена;
    иначе повторный пароль; аккаунту без пароля и без почты остаётся только приложение-код."""
    if os.environ.get("ADMIN_2FA", "").lower() == "totp":
        return "totp"
    if mail_on():
        return "email"
    return "password" if u["password_hash"] else "totp"


def _wait_left(created_at, limit=30):
    sent = datetime.strptime(created_at, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    return max(0, int(limit - (datetime.now(timezone.utc) - sent).total_seconds() + 0.999))


def _mail_hash(cid, code):
    return hashlib.sha256(f"{current_app.config['SECRET_KEY']}:adm:{cid}:{code}".encode()).hexdigest()


def _ts(delta):
    return (datetime.now(timezone.utc) + timedelta(seconds=delta)).strftime("%Y-%m-%d %H:%M:%S")


@admin_bp.route("/confirm-mail", methods=["GET", "POST"])
@rate_limit("admmail", 15, 600, post_only=True)
def confirm_mail():
    """Вход в панель по коду, который приходит на почту аккаунта."""
    if _confirm_mode(g.user) != "email":
        return redirect(url_for("admin.dashboard"))
    email = g.user["email"]
    cid = session.get("adm_code_id")
    row = q("SELECT * FROM email_codes WHERE id = ? AND email = ? AND purpose = 'admin'", (cid, email), one=True) if cid else None
    if row and row["expires_at"] < now_iso():
        row = None
    if request.method == "POST":
        if request.form.get("send"):
            wait = _wait_left(row["created_at"]) if row else 0
            if wait:
                flash(f"Новый код можно запросить через {wait} сек", "error")
            elif q("SELECT COUNT(*) AS n FROM email_codes WHERE email = ? AND created_at > ?", (email, _ts(-3600)), one=True)["n"] >= 5:
                flash("Слишком много писем за час. Попробуйте позже", "error")
            else:
                code = f"{secrets.randbelow(1_000_000):06d}"
                new = x("INSERT INTO email_codes (email, purpose, code_hash, payload, created_at, expires_at) VALUES (?,?,?,?,?,?)",
                        (email, "admin", "-", "", now_iso(), _ts(600)))
                x("UPDATE email_codes SET code_hash = ? WHERE id = ?", (_mail_hash(new, code), new))
                if row:
                    x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (row["id"],))
                if send_code(email, code, "admin"):
                    session["adm_code_id"] = new
                    flash("Код отправлен. Проверьте почту и папку «Спам»", "ok")
                else:
                    x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (new,))
                    flash("Не получилось отправить письмо. Проверьте SMTP_USER и SMTP_PASSWORD в Vercel", "error")
            return redirect(url_for("admin.confirm_mail"))
        code = re.sub(r"\D", "", request.form.get("code", ""))[:6]
        if not row:
            flash("Сначала получите код", "error")
        elif row["attempts"] >= 5:
            x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (row["id"],))
            flash("Слишком много ошибок. Получите новый код", "error")
        elif len(code) == 6 and secrets.compare_digest(_mail_hash(row["id"], code), row["code_hash"]):
            x("UPDATE email_codes SET expires_at = '', code_hash = '-' WHERE id = ?", (row["id"],))
            session.pop("adm_code_id", None)
            session["adm_2fa"] = time.time()
            _audit("admin_login", "email code")
            return redirect(url_for("admin.dashboard"))
        else:
            x("UPDATE email_codes SET attempts = attempts + 1 WHERE id = ?", (row["id"],))
            _audit("admin_2fa_failed", "email code")
            time.sleep(0.5)
            flash("Неверный код", "error")
        return redirect(url_for("admin.confirm_mail"))
    name, _, dom = email.partition("@")
    return render_template("admin/confirm_mail.html", sent=bool(row), masked=name[:2] + "***@" + dom,
                           wait=_wait_left(row["created_at"]) if row else 0)


@admin_bp.route("/confirm", methods=["GET", "POST"])
@rate_limit("admconfirm", 10, 600, post_only=True)
def confirm():
    """Повторный ввод пароля перед входом в панель (раз в 8 часов и после 30 минут бездействия)."""
    if _confirm_mode(g.user) != "password":
        return redirect(url_for("admin.dashboard"))
    if request.method == "POST":
        if check_password_hash(g.user["password_hash"], request.form.get("password", "")):
            session["adm_2fa"] = time.time()
            _audit("admin_login", "password")
            return redirect(url_for("admin.dashboard"))
        _audit("admin_2fa_failed", "password")
        time.sleep(0.5)
        flash("Неверный пароль", "error")
    return render_template("admin/confirm.html")


@admin_bp.context_processor
def admin_ctx():
    perms = g.get("perms", set())
    n = 0
    if "view_apps" in perms:
        n = q("SELECT COUNT(*) AS n FROM applications WHERE status = 'new'", one=True)["n"]
    return dict(new_count=n, can=perms, PERMS=PERMS, ACTIONS=ACTIONS)


@admin_bp.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


@admin_bp.get("/assets/<path:name>")
def asset(name):
    if name not in ("admin.js", "admin.css"):
        abort(404)
    return send_from_directory(ASSETS, name, max_age=31536000 if request.args.get("v") else 0)


# ---------- Двухфакторная защита ----------

@admin_bp.route("/2fa/setup", methods=["GET", "POST"])
@rate_limit("adm2fa", 10, 300)
def setup_2fa():
    if g.user["totp_secret_enc"]:
        return redirect(url_for("admin.two_fa"))
    secret = session.get("adm_new_secret") or totp_new_secret()
    session["adm_new_secret"] = secret
    if request.method == "POST":
        step = totp_verify(secret, request.form.get("code"))
        if step:
            x("UPDATE users SET totp_secret_enc = ?, totp_last_step = ? WHERE id = ?",
              (enc(secret), step, g.user["id"]))
            session.pop("adm_new_secret", None)
            session["adm_2fa"] = time.time()
            _audit("2fa_enabled")
            return redirect(url_for("admin.dashboard"))
        flash("Код не подошёл. Проверьте время на телефоне", "error")
    label = f"{current_app.config['SITE_NAME']}:{g.user['email']}".replace(" ", "%20")
    uri = f"otpauth://totp/{label}?secret={secret}&issuer=Admin"
    pretty = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return render_template("admin/setup_2fa.html", secret=pretty, uri=uri)


@admin_bp.route("/2fa", methods=["GET", "POST"])
@rate_limit("adm2fa", 10, 300)
def two_fa():
    if not g.user["totp_secret_enc"]:
        return redirect(url_for("admin.setup_2fa"))
    if request.method == "POST":
        step = totp_verify(dec(g.user["totp_secret_enc"]), request.form.get("code"), g.user["totp_last_step"])
        if step:
            x("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, g.user["id"]))
            session["adm_2fa"] = time.time()
            _audit("admin_login")
            return redirect(url_for("admin.dashboard"))
        _audit("admin_2fa_failed")
        flash("Неверный код", "error")
    return render_template("admin/two_fa.html")


@admin_bp.post("/exit")
def exit_admin():
    session.pop("adm_2fa", None)
    return redirect(url_for("index"))


# ---------- Заявки: общие функции ----------

APP_SQL = ("SELECT a.*, u.email AS parent_email, u.name AS parent_name FROM applications a "
           "LEFT JOIN users u ON u.id = a.user_id")
SOURCE_LABELS = {"quiz": "анкета", "hero": "первый экран", "final": "форма внизу",
                 "card": "карточка группы", "site": "сайт", "coaches": "блок тренеров"}


def _mask(phone):
    return phone[:5] + " *** ** " + phone[-2:] if len(phone) > 7 else "***"


def _app_row(r):
    phone = dec(r["phone_enc"])
    show = "view_phones" in g.perms
    return dict(
        id=r["id"], child=dec(r["child_name_enc"]), phone=phone if show else _mask(phone), phone_ok=show,
        age=AGE_GROUPS.get(r["age_group"], "Не выбран"), exp=EXPERIENCE.get(r["experience"], "-"),
        channel=CHANNELS.get(r["channel"], r["channel"]), channel_key=r["channel"], status=r["status"],
        source=SOURCE_LABELS.get(r["source"], r["source"]),
        note=dec(r["admin_note_enc"]) if r["admin_note_enc"] else "", created=r["created_at"],
        parent=(r["parent_name"] or r["parent_email"] or "") if r["user_id"] else "",
        parent_email=r["parent_email"] or "",
    )


def _online():
    return q("SELECT COUNT(DISTINCT vhash) AS n FROM visits WHERE ts > ?", (time.time() - 300,), one=True)["n"]


def _bars(rows, key="value"):
    top = max([r[key] for r in rows] + [1])
    for r in rows:
        r["h"] = round(r[key] / top * 100) // 5 * 5
    return rows


# ---------- Обзор ----------

@admin_bp.get("/")
def dashboard():
    today = datetime.now(timezone.utc).date()
    days = [(today - timedelta(days=i)) for i in range(13, -1, -1)]
    since = days[0].strftime("%Y-%m-%d")
    ctx = dict(kpi={}, chart=[], fresh=[], by_status={}, by_age={}, total=0)
    if "view_apps" in g.perms:
        per_day = Counter(r["d"] for r in q(
            "SELECT substr(created_at,1,10) AS d FROM applications WHERE created_at >= ?", (since,)))
        chart = _bars([dict(label=d.strftime("%d.%m"), value=per_day.get(d.strftime("%Y-%m-%d"), 0)) for d in days])
        by_status = {r["status"]: r["n"] for r in q("SELECT status, COUNT(*) AS n FROM applications GROUP BY status")}
        total = sum(by_status.values())
        ctx.update(
            chart=chart, by_status=by_status, total=total,
            by_age={r["age_group"]: r["n"] for r in q("SELECT age_group, COUNT(*) AS n FROM applications GROUP BY age_group")},
            fresh=[_app_row(r) for r in q(APP_SQL + " WHERE a.status = 'new' ORDER BY a.id DESC LIMIT 8")],
        )
        ctx["kpi"].update(
            today=per_day.get(today.strftime("%Y-%m-%d"), 0), week=sum(c["value"] for c in chart[-7:]),
            new=by_status.get("new", 0),
            passed_pct=round(by_status.get("passed", 0) / total * 100) if total else 0,
        )
    if "view_stats" in g.perms:
        ctx["kpi"]["online"] = _online()
        ctx["kpi"]["visitors_today"] = q(
            "SELECT COUNT(DISTINCT vhash) AS n FROM visits WHERE day = ?", (today.strftime("%Y-%m-%d"),), one=True)["n"]
    return render_template("admin/dashboard.html", **ctx)


# ---------- Заявки ----------

@admin_bp.get("/applications")
@need("view_apps")
def applications():
    status = request.args.get("status", "")
    age = request.args.get("age", "")
    search = request.args.get("q", "").strip().lower()[:60]
    sql, params = APP_SQL + " WHERE 1=1", []
    if status in STATUSES:
        sql += " AND a.status = ?"; params.append(status)
    if age in AGE_GROUPS:
        sql += " AND a.age_group = ?"; params.append(age)
    raw = q(sql + " ORDER BY a.id DESC LIMIT 1000", params)
    rows = [_app_row(r) for r in raw]
    if search:  # данные зашифрованы, поэтому ищем после расшифровки
        digits = "".join(ch for ch in search if ch.isdigit())
        full = {r["id"]: dec(r["phone_enc"]) for r in raw} if digits else {}
        rows = [r for r in rows if search in r["child"].lower() or search in r["parent_email"].lower()
                or (digits and "view_phones" in g.perms and digits in full.get(r["id"], ""))]
    return render_template("admin/applications.html", rows=rows, f_status=status, f_age=age, f_q=search)


@admin_bp.post("/applications/<int:app_id>")
@need("edit_apps")
def update_application(app_id):
    data = request.get_json(silent=True) or {}
    r = q("SELECT id, status FROM applications WHERE id = ?", (app_id,), one=True)
    if not r:
        abort(404)
    if "status" in data:
        if data["status"] not in STATUSES:
            abort(400)
        x("UPDATE applications SET status = ?, updated_at = ? WHERE id = ?", (data["status"], now_iso(), app_id))
        _audit("app_status", f"#{app_id}: {r['status']} -> {data['status']}")
    if "note" in data:
        note = str(data["note"])[:500]
        x("UPDATE applications SET admin_note_enc = ?, updated_at = ? WHERE id = ?",
          (enc(note) if note else None, now_iso(), app_id))
        _audit("app_note", f"#{app_id}")
    return jsonify(ok=True)


@admin_bp.post("/applications/<int:app_id>/delete")
@need("delete_apps")
def delete_application(app_id):
    if not q("SELECT id FROM applications WHERE id = ?", (app_id,), one=True):
        abort(404)
    x("DELETE FROM applications WHERE id = ?", (app_id,))
    _audit("app_deleted", f"#{app_id}")
    flash(f"Заявка №{app_id} удалена", "ok")
    back = request.form.get("back", "")
    return redirect(url_for("admin.dashboard") if back == "dashboard" else url_for("admin.applications"))


@admin_bp.get("/applications/export.csv")
@need("export")
def export_csv():
    buf = io.StringIO()
    buf.write("﻿")  # чтобы Excel правильно показал кириллицу
    w = csv.writer(buf, delimiter=";")
    w.writerow(["№", "Дата", "Ребёнок", "Телефон", "Возраст", "Опыт", "Связь", "Откуда", "Родитель", "Статус", "Заметка"])
    for r in (_app_row(r) for r in q(APP_SQL + " ORDER BY a.id DESC")):
        w.writerow([csv_safe(v) for v in (r["id"], r["created"], r["child"], r["phone"], r["age"], r["exp"],
                                          r["channel"], r["source"], r["parent_email"], STATUSES[r["status"]], r["note"])])
    _audit("export_csv")
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=zayavki.csv"})


# ---------- Посещения ----------

@admin_bp.get("/stats")
@need("view_stats")
def stats():
    today = datetime.now(timezone.utc).date()
    days = [(today - timedelta(days=i)) for i in range(13, -1, -1)]
    since14, since7 = days[0].strftime("%Y-%m-%d"), days[7].strftime("%Y-%m-%d")
    per_day = {r["day"]: r for r in q(
        "SELECT day, COUNT(DISTINCT vhash) AS visitors, "
        "SUM(CASE WHEN path <> '_ping' THEN 1 ELSE 0 END) AS views "
        "FROM visits WHERE day >= ? GROUP BY day", (since14,))}
    chart = _bars([dict(label=d.strftime("%d.%m"),
                        value=int((per_day.get(d.strftime("%Y-%m-%d")) or {"visitors": 0})["visitors"]),
                        views=int((per_day.get(d.strftime("%Y-%m-%d")) or {"views": 0})["views"] or 0))
                   for d in days])
    week_visitors = sum(c["value"] for c in chart[-7:])
    week_apps = q("SELECT COUNT(*) AS n FROM applications WHERE created_at >= ?", (since7,), one=True)["n"]

    def share(sql):
        rows = [dict(name=r["k"], n=r["n"]) for r in q(sql, (since7,))]
        total = sum(r["n"] for r in rows) or 1
        for r in rows:
            r["pct"] = round(r["n"] / total * 100)
            r["w"] = r["pct"] // 5 * 5
        return rows

    devices = share("SELECT device AS k, COUNT(DISTINCT vhash) AS n FROM visits WHERE day >= ? GROUP BY device ORDER BY n DESC")
    for d in devices:
        d["name"] = {"mobile": "Телефон", "desktop": "Компьютер"}.get(d["name"], d["name"])
    sources = share("SELECT source AS k, COUNT(DISTINCT vhash) AS n FROM visits WHERE day >= ? "
                    "AND source <> '' GROUP BY source ORDER BY n DESC LIMIT 6")
    hours = Counter(int(datetime.fromtimestamp(r["ts"], timezone(timedelta(hours=5))).hour) for r in q(
        "SELECT ts FROM visits WHERE day >= ? AND path <> '_ping'", (since7,)))
    hours_chart = _bars([dict(label=f"{h:02d}", value=hours.get(h, 0)) for h in range(24)])
    kpi = dict(online=_online(), today=chart[-1]["value"], week=week_visitors,
               conv=None, week_apps=week_apps)
    # процент считаем, только когда данных достаточно, иначе он вводит в заблуждение
    if week_visitors >= 20 and week_apps <= week_visitors:
        kpi["conv"] = round(week_apps / week_visitors * 100, 1)
    return render_template("admin/stats.html", kpi=kpi, chart=chart, devices=devices, sources=sources,
                           hours=hours_chart)


@admin_bp.get("/stats/online")
@need("view_stats")
def stats_online():
    return jsonify(online=_online())


# ---------- Родители ----------

@admin_bp.get("/users")
@need("view_parents")
def users():
    rows = q("SELECT u.*, (SELECT COUNT(*) FROM applications a WHERE a.user_id = u.id) AS apps "
             "FROM users u WHERE u.role <> 'admin' AND u.perms = '' ORDER BY u.id DESC LIMIT 1000")
    return render_template("admin/users.html", rows=rows)


@admin_bp.post("/users/<int:uid>/block")
@need("owner")
def block_user(uid):
    u = q("SELECT * FROM users WHERE id = ?", (uid,), one=True)
    if not u or u["role"] == "admin":
        abort(400)
    x("UPDATE users SET is_blocked = ? WHERE id = ?", (0 if u["is_blocked"] else 1, uid))
    _audit("user_unblock" if u["is_blocked"] else "user_block", u["email"])
    return redirect(request.referrer or url_for("admin.users"))


@admin_bp.post("/users/<int:uid>/delete")
@need("owner")
def delete_user(uid):
    """Удаление аккаунта и заявок родителя по его просьбе (право на удаление персональных данных)."""
    u = q("SELECT * FROM users WHERE id = ?", (uid,), one=True)
    if not u or u["role"] == "admin":
        abort(400)
    x("DELETE FROM applications WHERE user_id = ?", (uid,))
    x("DELETE FROM users WHERE id = ?", (uid,))
    _audit("account_deleted", u["email"])
    flash(f"Аккаунт {u['email']} и его заявки удалены", "ok")
    return redirect(url_for("admin.users"))


# ---------- Команда (только владелец) ----------

def _form_perms():
    return ",".join(p for p in PERMS if request.form.get("p_" + p))


@admin_bp.get("/team")
@need("owner")
def team():
    staff = q("SELECT id, email, name, perms, is_blocked, last_login_at, totp_secret_enc FROM users "
              "WHERE perms <> '' AND role <> 'admin' ORDER BY id")
    invites = q("SELECT id, email, perms, expires_at FROM invites WHERE used_at IS NULL AND expires_at > ? "
                "ORDER BY id DESC", (now_iso(),))
    link = session.pop("new_invite_link", None)
    return render_template("admin/team.html", staff=staff, invites=invites, presets=PERM_PRESETS, link=link)


@admin_bp.post("/team/invite")
@need("owner")
@rate_limit("invite_create", 20, 3600)
def team_invite():
    email = (request.form.get("email") or "").strip().lower()[:254]
    perms = _form_perms()
    if not valid_email(email):
        flash("Проверьте почту помощника", "error")
    elif not perms:
        flash("Отметьте хотя бы одно право", "error")
    elif q("SELECT 1 AS one FROM users WHERE email = ? AND role = 'admin'", (email,), one=True):
        flash("Это почта владельца", "error")
    else:
        token = secrets.token_urlsafe(32)
        expires = (datetime.now(timezone.utc) + timedelta(hours=INVITE_TTL_H)).strftime("%Y-%m-%d %H:%M:%S")
        x("UPDATE invites SET used_at = ? WHERE email = ? AND used_at IS NULL", ("отменено", email))
        x("INSERT INTO invites (email, perms, token_hash, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?)",
          (email, perms, hashlib.sha256(token.encode()).hexdigest(), g.user["id"], now_iso(), expires))
        _audit("staff_invited", f"{email}: {perms}")
        session["new_invite_link"] = url_for("invite", token=token, _external=True)
    return redirect(url_for("admin.team"))


@admin_bp.post("/team/<int:uid>")
@need("owner")
def team_update(uid):
    u = q("SELECT * FROM users WHERE id = ? AND role <> 'admin'", (uid,), one=True)
    if not u:
        abort(404)
    if request.form.get("remove"):
        x("UPDATE users SET perms = '' WHERE id = ?", (uid,))
        _audit("staff_removed", u["email"])
        flash(f"{u['email']} больше не в команде", "ok")
    else:
        perms = _form_perms()
        x("UPDATE users SET perms = ? WHERE id = ?", (perms, uid))
        _audit("staff_perms", f"{u['email']}: {perms or 'нет прав'}")
        flash("Права сохранены" if perms else f"{u['email']} больше не в команде", "ok")
    return redirect(url_for("admin.team"))


@admin_bp.post("/team/invite/<int:inv_id>/cancel")
@need("owner")
def team_invite_cancel(inv_id):
    x("UPDATE invites SET used_at = ? WHERE id = ? AND used_at IS NULL", ("отменено", inv_id))
    _audit("invite_cancelled", f"#{inv_id}")
    return redirect(url_for("admin.team"))


# ---------- Проверка безопасности (только этого сайта) ----------

@admin_bp.route("/security-check", methods=["GET", "POST"])
@need("view_security")
@rate_limit("selfcheck", 6, 600, post_only=True)
def security_check():
    items, score = None, None
    if request.method == "POST":
        from selfcheck import run_checks
        items, score = run_checks(request.host_url, current_app.config["ADMIN_PATH"], current_app.config)
        _audit("security_check", f"ok={score['ok']} warn={score['warn']} bad={score['bad']}")
    return render_template("admin/security_check.html", items=items, score=score)


# ---------- Журнал безопасности ----------

@admin_bp.get("/audit")
@need("view_security")
def audit():
    rows = q("SELECT a.*, u.email FROM audit_log a LEFT JOIN users u ON u.id = a.user_id "
             "ORDER BY a.id DESC LIMIT 300")
    since = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    failed = q("SELECT COUNT(*) AS n FROM audit_log WHERE action LIKE ? AND created_at >= ?",
               ("%failed%", since), one=True)["n"]
    return render_template("admin/audit.html", rows=rows, failed=failed)
