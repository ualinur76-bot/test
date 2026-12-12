"""База данных.
На Vercel: Postgres (Neon), адрес берётся из переменной DATABASE_URL.
На своём компьютере без DATABASE_URL: файл SQLite в папке instance/.
Все запросы только с параметрами (?), без склейки строк: SQL-инъекции невозможны."""
import os
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g

PG_URL, IS_PG = "", False
_pg_connect = None  # подменяется в тестах


def configure():
    """Читает DATABASE_URL (Neon/Vercel Postgres). Вызывается при старте приложения."""
    global PG_URL, IS_PG
    PG_URL = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL") or ""
    IS_PG = PG_URL.startswith(("postgres://", "postgresql://"))

TABLES = {
    "users": """
        id              {pk},
        email           TEXT NOT NULL UNIQUE,
        name            TEXT NOT NULL DEFAULT '',
        password_hash   TEXT,
        google_sub      TEXT UNIQUE,
        role            TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user','admin')),
        is_blocked      INTEGER NOT NULL DEFAULT 0,
        totp_secret_enc TEXT,
        totp_last_step  BIGINT NOT NULL DEFAULT 0,
        failed_logins   INTEGER NOT NULL DEFAULT 0,
        locked_until    TEXT,
        created_at      TEXT NOT NULL,
        last_login_at   TEXT,
        perms           TEXT NOT NULL DEFAULT ''""",
    "applications": """
        id              {pk},
        user_id         BIGINT REFERENCES users(id) ON DELETE SET NULL,
        child_name_enc  TEXT NOT NULL,
        phone_enc       TEXT NOT NULL,
        age_group       TEXT NOT NULL,
        experience      TEXT NOT NULL DEFAULT '',
        channel         TEXT NOT NULL DEFAULT 'call',
        source          TEXT NOT NULL DEFAULT 'site',
        status          TEXT NOT NULL DEFAULT 'new'
                        CHECK (status IN ('new','called','invited','passed','not_passed','cancelled')),
        admin_note_enc  TEXT,
        created_at      TEXT NOT NULL,
        updated_at      TEXT NOT NULL""",
    "audit_log": """
        id          {pk},
        user_id     BIGINT,
        action      TEXT NOT NULL,
        details     TEXT NOT NULL DEFAULT '',
        ip          TEXT NOT NULL DEFAULT '',
        created_at  TEXT NOT NULL""",
    # приглашения помощников: в базе только хэш ссылки, саму ссылку видит лишь владелец
    "invites": """
        id          {pk},
        email       TEXT NOT NULL,
        perms       TEXT NOT NULL DEFAULT '',
        token_hash  TEXT NOT NULL UNIQUE,
        created_by  BIGINT,
        created_at  TEXT NOT NULL,
        expires_at  TEXT NOT NULL,
        used_at     TEXT""",
    # посещения без cookie и без IP: только суточный обезличенный отпечаток
    "visits": """
        id      {pk},
        ts      DOUBLE PRECISION NOT NULL,
        day     TEXT NOT NULL,
        vhash   TEXT NOT NULL,
        path    TEXT NOT NULL,
        device  TEXT NOT NULL DEFAULT '',
        source  TEXT NOT NULL DEFAULT ''""",
    # коды из письма: сам код не хранится, только его отпечаток
    "email_codes": """
        id          {pk},
        email       TEXT NOT NULL,
        purpose     TEXT NOT NULL,
        code_hash   TEXT NOT NULL,
        payload     TEXT NOT NULL DEFAULT '',
        attempts    INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT NOT NULL,
        expires_at  TEXT NOT NULL""",
    # лимиты запросов хранятся в базе: на Vercel много копий сайта, память у них не общая
    "rate_hits": """
        id   {pk},
        k    TEXT NOT NULL,
        ts   DOUBLE PRECISION NOT NULL""",
}
INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_app_status ON applications(status)",
    "CREATE INDEX IF NOT EXISTS idx_app_created ON applications(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_app_user ON applications(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_rate ON rate_hits(k, ts)",
    "CREATE INDEX IF NOT EXISTS idx_visits_ts ON visits(ts)",
    "CREATE INDEX IF NOT EXISTS idx_visits_day ON visits(day)",
    "CREATE INDEX IF NOT EXISTS idx_visits_vhash ON visits(vhash, ts)",
    "CREATE INDEX IF NOT EXISTS idx_codes_email ON email_codes(email, created_at)",
]


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _connect_pg():
    if _pg_connect:
        return _pg_connect()
    import psycopg
    from psycopg.rows import dict_row
    return psycopg.connect(PG_URL, row_factory=dict_row, autocommit=True, connect_timeout=10)


def _connect_sqlite(path):
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA secure_delete = ON")
    return conn


def get_db():
    if "db" not in g:
        g.db = _connect_pg() if IS_PG else _connect_sqlite(current_app.config["DATABASE"])
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def _schema_statements():
    pk = "BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY" if IS_PG else "INTEGER PRIMARY KEY AUTOINCREMENT"
    out = [f"CREATE TABLE IF NOT EXISTS {name} ({cols.format(pk=pk)})" for name, cols in TABLES.items()]
    return out + INDEXES


def init_db(app):
    if IS_PG:
        conn = _connect_pg()
        for stmt in _schema_statements():
            conn.execute(stmt)
        # обновление старой базы: новая колонка прав помощников
        conn.execute("ALTER TABLE users ADD COLUMN IF NOT EXISTS perms TEXT NOT NULL DEFAULT ''")
        conn.close()
    else:
        path = app.config["DATABASE"]
        os.makedirs(os.path.dirname(path), exist_ok=True)
        conn = sqlite3.connect(path)
        for stmt in _schema_statements():
            conn.execute(stmt)
        cols = [r[1] for r in conn.execute("PRAGMA table_info(users)")]
        if "perms" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN perms TEXT NOT NULL DEFAULT ''")
        conn.commit()
        conn.close()
        try:
            os.chmod(path, 0o600)  # файл базы читает только владелец процесса
        except OSError:
            pass
    app.teardown_appcontext(close_db)


def _sql(sql):
    return sql.replace("?", "%s") if IS_PG else sql


def q(sql, params=(), one=False):
    cur = get_db().execute(_sql(sql), tuple(params))
    rows = cur.fetchall()
    return (rows[0] if rows else None) if one else rows


def x(sql, params=()):
    """Изменение данных. Для INSERT возвращает id новой строки."""
    db = get_db()
    is_insert = sql.lstrip().upper().startswith("INSERT")
    if IS_PG:
        cur = db.execute(_sql(sql + (" RETURNING id" if is_insert else "")), tuple(params))
        return cur.fetchone()["id"] if is_insert else None
    cur = db.execute(sql, tuple(params))
    db.commit()
    return cur.lastrowid
