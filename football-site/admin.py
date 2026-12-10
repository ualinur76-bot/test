"""Админ-панель. Адрес задаётся в .env (ADMIN_PATH) и нигде на сайте не упоминается.
Всем, кроме администратора, отвечает 404, будто страницы не существует.
Вход: обычный аккаунт с ролью admin + код из Google Authenticator."""
import csv
import io
import os
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

from flask import (Blueprint, Response, abort, current_app, flash, g, jsonify,
                   redirect, render_template, request, send_from_directory,
                   session, url_for)

from constants import AGE_GROUPS, CHANNELS, EXPERIENCE, STATUSES
from db import now_iso, q, x
from security import csv_safe, dec, enc, rate_limit, totp_new_secret, totp_verify

admin_bp = Blueprint("admin", __name__)
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "admin_assets")
TWO_FA_TTL = 8 * 3600      # код 2FA спрашиваем раз в 8 часов
IDLE_TTL = 30 * 60         # 30 минут бездействия: выход из админки


def _audit(action, details=""):
    x("INSERT INTO audit_log (user_id, action, details, ip, created_at) VALUES (?,?,?,?,?)",
      (g.user["id"], action, details[:300], request.remote_addr or "", now_iso()))


@admin_bp.before_request
def guard():
    allow = os.environ.get("ADMIN_IP_ALLOWLIST", "").strip()
    if allow and request.remote_addr not in {a.strip() for a in allow.split(",")}:
        abort(404)
    if not g.user or g.user["role"] != "admin":
        abort(404)  # не выдаём даже факт существования админки
    now = time.time()
    if now - session.get("adm_seen", now) > IDLE_TTL:
        session.pop("adm_2fa", None)
    session["adm_seen"] = now
    if request.endpoint in ("admin.two_fa", "admin.setup_2fa", "admin.asset"):
        return
    if not g.user["totp_secret_enc"]:
        return redirect(url_for("admin.setup_2fa"))
    if now - session.get("adm_2fa", 0) > TWO_FA_TTL:
        return redirect(url_for("admin.two_fa"))


@admin_bp.context_processor
def admin_ctx():
    n = q("SELECT COUNT(*) AS n FROM applications WHERE status = 'new'", one=True)["n"]
    return dict(new_count=n)


@admin_bp.after_request
def no_cache(resp):
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Robots-Tag"] = "noindex, nofollow"
    return resp


@admin_bp.get("/assets/<path:name>")
def asset(name):
    # Скрипты и стили админки отдаются только администратору, в публичной папке их нет
    if name not in ("admin.js", "admin.css"):
        abort(404)
    return send_from_directory(ASSETS, name, max_age=0)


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


# ---------- Обзор ----------

def _app_row(r):
    return dict(
        id=r["id"], child=dec(r["child_name_enc"]), phone=dec(r["phone_enc"]),
        age=AGE_GROUPS.get(r["age_group"], "Не выбран"), age_key=r["age_group"],
        exp=EXPERIENCE.get(r["experience"], "-"), channel=CHANNELS.get(r["channel"], r["channel"]),
        channel_key=r["channel"], status=r["status"], source=r["source"],
        note=dec(r["admin_note_enc"]) if r["admin_note_enc"] else "",
        created=r["created_at"], has_account=bool(r["user_id"]),
    )


@admin_bp.get("/")
def dashboard():
    today = datetime.now(timezone.utc).date()
    days = [(today - timedelta(days=i)) for i in range(13, -1, -1)]
    since = days[0].strftime("%Y-%m-%d")
    per_day = Counter(r["d"] for r in q(
        "SELECT substr(created_at,1,10) AS d FROM applications WHERE created_at >= ?", (since,)))
    chart = [dict(label=d.strftime("%d.%m"), value=per_day.get(d.strftime("%Y-%m-%d"), 0)) for d in days]
    top = max([c["value"] for c in chart] + [1])
    for c in chart:
        c["h"] = round(c["value"] / top * 100)

    by_status = {r["status"]: r["n"] for r in q("SELECT status, COUNT(*) AS n FROM applications GROUP BY status")}
    total = sum(by_status.values())
    kpi = dict(
        today=per_day.get(today.strftime("%Y-%m-%d"), 0),
        week=sum(c["value"] for c in chart[-7:]),
        new=by_status.get("new", 0),
        users=q("SELECT COUNT(*) AS n FROM users", one=True)["n"],
        passed_pct=round(by_status.get("passed", 0) / total * 100) if total else 0,
        total=total,
    )
    by_age = {r["age_group"]: r["n"] for r in q("SELECT age_group, COUNT(*) AS n FROM applications GROUP BY age_group")}
    fresh = [_app_row(r) for r in q("SELECT * FROM applications WHERE status = 'new' ORDER BY id DESC LIMIT 8")]
    return render_template("admin/dashboard.html", kpi=kpi, chart=chart, by_status=by_status,
                           by_age=by_age, fresh=fresh, total=total)


# ---------- Заявки ----------

@admin_bp.get("/applications")
def applications():
    status = request.args.get("status", "")
    age = request.args.get("age", "")
    search = request.args.get("q", "").strip().lower()[:60]
    sql, params = "SELECT * FROM applications WHERE 1=1", []
    if status in STATUSES:
        sql += " AND status = ?"; params.append(status)
    if age in AGE_GROUPS:
        sql += " AND age_group = ?"; params.append(age)
    rows = [_app_row(r) for r in q(sql + " ORDER BY id DESC LIMIT 1000", params)]
    if search:  # данные зашифрованы, поэтому ищем после расшифровки
        digits = "".join(ch for ch in search if ch.isdigit())
        rows = [r for r in rows if search in r["child"].lower() or (digits and digits in r["phone"])]
    return render_template("admin/applications.html", rows=rows, f_status=status, f_age=age, f_q=search)


@admin_bp.post("/applications/<int:app_id>")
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
def delete_application(app_id):
    x("DELETE FROM applications WHERE id = ?", (app_id,))
    _audit("app_deleted", f"#{app_id}")
    flash(f"Заявка #{app_id} удалена", "ok")
    return redirect(url_for("admin.applications"))


@admin_bp.get("/applications/export.csv")
def export_csv():
    buf = io.StringIO()
    buf.write("﻿")  # чтобы Excel правильно показал кириллицу
    w = csv.writer(buf, delimiter=";")
    w.writerow(["№", "Дата", "Ребёнок", "Телефон", "Возраст", "Опыт", "Связь", "Статус", "Заметка"])
    for r in (_app_row(r) for r in q("SELECT * FROM applications ORDER BY id DESC")):
        w.writerow([csv_safe(v) for v in (r["id"], r["created"], r["child"], r["phone"], r["age"],
                                          r["exp"], r["channel"], STATUSES[r["status"]], r["note"])])
    _audit("export_csv")
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=zayavki.csv"})


# ---------- Пользователи ----------

@admin_bp.get("/users")
def users():
    rows = q("SELECT u.*, (SELECT COUNT(*) FROM applications a WHERE a.user_id = u.id) AS apps "
             "FROM users u ORDER BY u.id DESC LIMIT 1000")
    return render_template("admin/users.html", rows=rows)


@admin_bp.post("/users/<int:uid>/block")
def block_user(uid):
    u = q("SELECT * FROM users WHERE id = ?", (uid,), one=True)
    if not u or u["role"] == "admin":
        abort(400)
    x("UPDATE users SET is_blocked = ? WHERE id = ?", (0 if u["is_blocked"] else 1, uid))
    _audit("user_unblock" if u["is_blocked"] else "user_block", u["email"])
    return redirect(url_for("admin.users"))


# ---------- Журнал безопасности ----------

@admin_bp.get("/audit")
def audit():
    rows = q("SELECT a.*, u.email FROM audit_log a LEFT JOIN users u ON u.id = a.user_id "
             "ORDER BY a.id DESC LIMIT 300")
    since = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    failed = q("SELECT COUNT(*) AS n FROM audit_log WHERE action LIKE ? AND created_at >= ?",
               ("%failed%", since), one=True)["n"]
    return render_template("admin/audit.html", rows=rows, failed=failed)
