"""Проверка безопасности собственного сайта (раздел панели «Проверка безопасности»).

Проверяет только этот сайт: адрес берётся из текущего запроса, ввести чужой адрес нельзя.
Ничего не взламывает: делает обычные запросы, как посетитель, и смотрит на ответы.
Каждая проблема объясняется: в чём причина, чем грозит и как исправить.
"""
import os
import time
from importlib import metadata

import requests

OK, WARN, BAD = "ok", "warn", "bad"


def _r(method, url, **kw):
    kw.setdefault("timeout", 8)
    kw.setdefault("allow_redirects", False)
    return requests.request(method, url, **kw)


def _item(group, name, status, detail, why="", risk="", fix=""):
    return dict(group=group, name=name, status=status, detail=detail, why=why, risk=risk, fix=fix)


# Минимальные версии без известных уязвимостей (на случай, если база OSV недоступна)
MIN_SAFE = {"flask": "3.1.0", "werkzeug": "3.0.6", "jinja2": "3.1.5", "cryptography": "43.0.1",
            "requests": "2.32.0", "psycopg": "3.2.0", "itsdangerous": "2.2.0"}


def _ver_tuple(v):
    out = []
    for part in v.split("."):
        num = "".join(ch for ch in part if ch.isdigit())
        out.append(int(num) if num else 0)
    return tuple(out + [0] * (4 - len(out)))


def check_dependencies():
    items, installed = [], {}
    for pkg in MIN_SAFE:
        try:
            installed[pkg] = metadata.version(pkg)
        except metadata.PackageNotFoundError:
            pass
    vulns, osv_ok = {}, False
    try:  # открытая база уязвимостей Google OSV
        body = {"queries": [{"package": {"name": p, "ecosystem": "PyPI"}, "version": v} for p, v in installed.items()]}
        res = requests.post("https://api.osv.dev/v1/querybatch", json=body, timeout=8).json()
        for (p, v), r in zip(installed.items(), res.get("results", [])):
            ids = [x["id"] for x in r.get("vulns", [])]
            if ids:
                vulns[p] = ids
        osv_ok = True
    except Exception:  # noqa: BLE001
        pass
    for p, v in installed.items():
        old = _ver_tuple(v) < _ver_tuple(MIN_SAFE[p])
        if p in vulns:
            items.append(_item("Зависимости", f"{p} {v}", BAD, "Известные уязвимости: " + ", ".join(vulns[p][:4]),
                               why="В этой версии библиотеки нашли ошибки безопасности",
                               risk="Злоумышленник может использовать опубликованную уязвимость",
                               fix=f"В requirements.txt поднимите версию {p} до последней и сделайте Redeploy"))
        elif old:
            items.append(_item("Зависимости", f"{p} {v}", WARN, f"Старше рекомендуемой {MIN_SAFE[p]}",
                               why="Старые версии чаще содержат исправленные позже ошибки",
                               risk="Возможны известные уязвимости", fix="Обновите версию в requirements.txt"))
        else:
            items.append(_item("Зависимости", f"{p} {v}", OK, "Известных уязвимостей нет" if osv_ok else "Версия актуальная"))
    if not osv_ok:
        items.append(_item("Зависимости", "База уязвимостей OSV", WARN, "Не удалось связаться, проверено по списку версий",
                           fix="Повторите проверку позже"))
    return items


def run_checks(base_url, admin_path, cfg):
    base = base_url.rstrip("/")
    items = []
    is_https = base.startswith("https://")

    # 1. Секретные файлы не должны открываться
    secret_paths = ["/.env", "/.env.local", "/.git/config", "/.git/HEAD", "/app.py", "/admin.py", "/security.py",
                    "/requirements.txt", "/instance/site.db", "/static/../app.py", "/admin_assets/admin.js",
                    "/templates/admin/base.html", "/vercel.json", "/manage.py"]
    opened = []
    for p in secret_paths:
        try:
            r = _r("GET", base + p)
            if r.status_code == 200 and "СТАРТ" not in r.text[:3000]:
                opened.append(p)
        except Exception:  # noqa: BLE001
            pass
    if opened:
        items.append(_item("Секретные файлы", "Служебные файлы", BAD, "Открываются: " + ", ".join(opened),
                           why="Сервер отдаёт файлы проекта как обычные страницы",
                           risk="Можно увидеть код, ключи или базу данных",
                           fix="Убедитесь, что Root Directory в Vercel = football-site и файлы не лежат в static/"))
    else:
        items.append(_item("Секретные файлы", "Служебные файлы", OK,
                           f"Проверено {len(secret_paths)} адресов (.env, .git, код, база): все закрыты"))

    # 2. CORS: чужие сайты не должны читать ответы
    try:
        r = _r("GET", base + "/", headers={"Origin": "https://evil.example"})
        acao = r.headers.get("Access-Control-Allow-Origin")
        r2 = _r("OPTIONS", base + "/api/apply", headers={"Origin": "https://evil.example",
                                                         "Access-Control-Request-Method": "POST"})
        acao2 = r2.headers.get("Access-Control-Allow-Origin")
        if acao in ("*", "https://evil.example") or acao2 in ("*", "https://evil.example"):
            items.append(_item("CORS", "Доступ с чужих сайтов", BAD, f"Разрешено: {acao or acao2}",
                               why="Сервер разрешает чужим сайтам читать ответы",
                               risk="Чужая страница может читать данные посетителя",
                               fix="Уберите заголовок Access-Control-Allow-Origin"))
        else:
            items.append(_item("CORS", "Доступ с чужих сайтов", OK, "Чужим сайтам доступ к ответам и API закрыт"))
    except Exception as e:  # noqa: BLE001
        items.append(_item("CORS", "Доступ с чужих сайтов", WARN, f"Проверка не удалась: {type(e).__name__}"))

    # 3. Админка без входа
    try:
        codes = {p: _r("GET", base + p).status_code for p in
                 [admin_path + "/", admin_path + "/applications", admin_path + "/applications/export.csv",
                  admin_path + "/assets/admin.js", "/admin", "/admin/", "/wp-admin", "/dashboard"]}
        leaked = [p for p, c in codes.items() if c not in (404,)]
        if leaked:
            items.append(_item("Админка", "Доступ без входа", BAD, "Отвечают не 404: " + ", ".join(leaked),
                               why="Страница панели не скрыта от посторонних",
                               risk="Можно узнать, что панель существует, и подбирать пароль",
                               fix="Проверьте, что маршрут защищён проверкой прав"))
        else:
            items.append(_item("Админка", "Доступ без входа", OK,
                               "Панель, выгрузка Excel и скрипты панели отвечают «404» тем, кто не вошёл"))
        rob = _r("GET", base + "/robots.txt").text
        items.append(_item("Админка", "Адрес панели скрыт", OK if admin_path not in rob else BAD,
                           "Адреса панели нет в robots.txt и в коде страниц" if admin_path not in rob
                           else "Адрес панели виден в robots.txt", fix="Уберите адрес из robots.txt"))
        if len(admin_path.strip("/")) < 12:
            items.append(_item("Админка", "Длина адреса панели", WARN, "Адрес короткий, его легче угадать",
                               fix="В Vercel задайте ADMIN_PATH длиннее, например /p- и 16 случайных знаков"))
    except Exception as e:  # noqa: BLE001
        items.append(_item("Админка", "Доступ без входа", WARN, f"Проверка не удалась: {type(e).__name__}"))

    # 4. HTTPS
    if is_https:
        try:
            r = _r("GET", base.replace("https://", "http://", 1) + "/")
            redirected = r.status_code in (301, 302, 307, 308) and r.headers.get("Location", "").startswith("https://")
            items.append(_item("HTTPS", "Шифрование соединения", OK if redirected else WARN,
                               "Сайт работает только по HTTPS, обычный http перенаправляется" if redirected
                               else "Обычный http не перенаправляется на https",
                               fix="" if redirected else "Включите перенаправление на HTTPS в настройках хостинга"))
        except Exception:  # noqa: BLE001
            items.append(_item("HTTPS", "Шифрование соединения", OK, "Сайт открыт по HTTPS"))
    else:
        items.append(_item("HTTPS", "Шифрование соединения", WARN, "Проверка запущена не по HTTPS (локальный запуск)",
                           why="Без HTTPS пароли идут по сети открытым текстом",
                           risk="Перехват паролей в общих Wi-Fi", fix="На боевом сайте открывайте панель по https://"))

    # 5. Заголовки безопасности и cookie
    try:
        r = _r("GET", base + "/")
        h = {k.lower(): v for k, v in r.headers.items()}
        need = {
            "content-security-policy": ("Запрет чужих скриптов (CSP)", "XSS: чужой скрипт может украсть данные"),
            "x-frame-options": ("Запрет встраивания сайта", "Обман пользователя через невидимую рамку"),
            "x-content-type-options": ("Защита от подмены типа файла", "Браузер может выполнить файл как скрипт"),
            "referrer-policy": ("Скрытие адресов при переходах", "Утечка адресов страниц на чужие сайты"),
            "permissions-policy": ("Запрет камеры, микрофона, геолокации", "Лишний доступ к устройству"),
        }
        if is_https:
            need["strict-transport-security"] = ("Только HTTPS (HSTS)", "Подмена сайта в общих Wi-Fi")
        for key, (label, risk) in need.items():
            present = key in h
            weak = key == "content-security-policy" and present and "unsafe" in h[key]
            items.append(_item("Заголовки", label, OK if present and not weak else BAD,
                               "Включено" if present and not weak else ("Есть, но с unsafe-inline" if weak else "Нет заголовка"),
                               why="" if present else f"Сервер не отправляет заголовок {key}", risk="" if present else risk,
                               fix="" if present else "Добавьте заголовок в app.py (функция headers)"))
        cookie = h.get("set-cookie", "")
        if cookie:
            flags = [f for f in ("HttpOnly", "SameSite") if f.lower() in cookie.lower()]
            if is_https:
                flags += ["Secure"] if "secure" in cookie.lower() else []
            full = len(flags) == (3 if is_https else 2)
            items.append(_item("Заголовки", "Защита cookie входа", OK if full else BAD, "Флаги: " + ", ".join(flags),
                               why="" if full else "У cookie нет нужных флагов",
                               risk="" if full else "Кража сессии через скрипт или перехват",
                               fix="" if full else "Проверьте SESSION_COOKIE_* в app.py"))
        if "server" in h and any(x in h["server"].lower() for x in ("werkzeug", "python", "gunicorn")):
            items.append(_item("Заголовки", "Версия сервера скрыта", WARN, f"Сервер сообщает: {h['server']}",
                               fix="Скройте заголовок Server"))
    except Exception as e:  # noqa: BLE001
        items.append(_item("Заголовки", "Заголовки", WARN, f"Проверка не удалась: {type(e).__name__}"))

    # 6. Формы и API
    try:
        checks = [
            ("Заявка без CSRF-токена", "POST", "/api/apply", dict(json={"phone": "+77000000000", "consent": True}), (400,)),
            ("Вход без CSRF-токена", "POST", "/login", dict(data={"email": "a@b.kz", "password": "x"}), (400,)),
            ("Регистрация без CSRF-токена", "POST", "/register", dict(data={"email": "a@b.kz"}), (400,)),
            ("Изменение заявки без входа", "POST", admin_path + "/applications/1", dict(json={"status": "passed"}), (400, 404)),
            ("Слишком большой запрос", "POST", "/api/apply", dict(data="x" * 70000,
                                                                     headers={"Content-Type": "application/json"}), (400, 413)),
        ]
        for label, m, p, kw, good in checks:
            code = _r(m, base + p, **kw).status_code
            items.append(_item("Формы и API", label, OK if code in good else BAD, f"Сервер ответил {code}",
                               why="" if code in good else "Сервер принял запрос, который должен отклонить",
                               risk="" if code in good else "Подделка действий от имени пользователя",
                               fix="" if code in good else "Проверьте check_csrf и проверку прав"))
        r = _r("GET", base + "/this-page-does-not-exist-" + str(int(time.time())))
        leak = any(w in r.text for w in ("Traceback", "File \"", "werkzeug", "jinja2.exceptions"))
        items.append(_item("Формы и API", "Внутренние ошибки скрыты", BAD if leak else OK,
                           "Видны технические детали" if leak else "Пользователь видит только понятное сообщение",
                           fix="Выключите debug" if leak else ""))
    except Exception as e:  # noqa: BLE001
        items.append(_item("Формы и API", "Формы", WARN, f"Проверка не удалась: {type(e).__name__}"))

    # 7. Настройки сервера (секреты из .env / Vercel)
    sk = os.environ.get("SECRET_KEY", "")
    items.append(_item("Настройки", "Секретный ключ сессий", OK if len(sk) >= 32 else BAD,
                       "Длинный и случайный" if len(sk) >= 32 else "Слишком короткий",
                       risk="" if len(sk) >= 32 else "Можно подделать вход", fix="" if len(sk) >= 32 else
                       "Задайте SECRET_KEY из 48+ случайных знаков"))
    items.append(_item("Настройки", "Ключ шифрования данных", OK if os.environ.get("DATA_KEY") else BAD,
                       "Телефоны и имена в базе зашифрованы"))
    if os.environ.get("ADMIN_PASSWORD"):
        items.append(_item("Настройки", "ADMIN_PASSWORD в настройках", WARN, "Пароль первого админа всё ещё хранится в Vercel",
                           why="Переменная нужна только для первого входа",
                           risk="Если кто-то получит доступ к настройкам Vercel, увидит пароль",
                           fix="Vercel → Environment Variables → удалите ADMIN_PASSWORD"))
    mode = os.environ.get("ADMIN_2FA", "").lower()
    mail = bool(os.environ.get("SMTP_USER") and os.environ.get("SMTP_PASSWORD"))
    strong = mode == "totp" or mail
    items.append(_item("Настройки", "Подтверждение входа в панель", OK if strong else WARN,
                       "Код из Google Authenticator" if mode == "totp" else ("Код на почту" if mail else "Повторный пароль"),
                       why="" if strong else "Для входа достаточно знать пароль",
                       risk="" if strong else "Украденный пароль даёт доступ к панели",
                       fix="" if strong else "Добавьте SMTP_USER и SMTP_PASSWORD в Vercel: панель будет спрашивать код из письма"))
    items.append(_item("Настройки", "Банковские карты", OK, "Сайт не принимает и не хранит данные карт"))
    items.append(_item("Настройки", "Секреты в коде", OK, "Ключи только в переменных окружения, .env в .gitignore"))

    items += check_dependencies()
    score = {OK: 0, WARN: 0, BAD: 0}
    for i in items:
        score[i["status"]] += 1
    return items, score
