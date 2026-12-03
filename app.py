"""Луна · сервер на Flask.

Запуск:  python app.py      (подробнее — README.md)

Сервер хранит только зашифрованные данные. Каждый запрос к /api (кроме входа)
должен быть подписан личным ключом пользователя — иначе он отклоняется,
а IP, с которого идут неподписанные запросы, блокируется.
"""
import json
import re
import secrets
import threading
import time

from flask import Flask, Response, abort, g, jsonify, request

import config
import assistant
import rules
import security
import storage
import telegram_bot

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = config.MAX_BLOB + 1024
app.json.ensure_ascii = False
storage.init()
print(f"[LUNA STORAGE] Backend: {config.DB_BACKEND}", flush=True)


def sync_configured_owner():
    """Assign owner privileges only to a server-configured account UID."""
    uid = config.ADMIN_UID
    if not re.fullmatch(r"u[a-f0-9]{20}", uid):
        return
    exists = storage.conn().execute("SELECT 1 FROM accounts WHERE uid=?", (uid,)).fetchone()
    if exists:
        current = rules.owner_uid()
        if current != uid:
            storage.put("meta/owner", {"uid": uid})
            print("[LUNA OWNER] Owner UID loaded from LUNA_ADMIN_UID.", flush=True)


sync_configured_owner()
telegram_bot.setup_webhook()

USER_RE = re.compile(r"^[a-z0-9_.]{3,24}$")
PRESENCE = {}           # uid -> {"t":..., "typing":...}; только в памяти
PRES_LOCK = threading.Lock()
OPEN = {
    "/api/auth/register", "/api/auth/login-info", "/api/auth/login",
    "/api/auth/forgot-start", "/api/auth/forgot-reset", "/api/bot/ask"
}



def err(msg, code=400):
    return jsonify({"error": msg}), code


# ---------------- охрана каждого запроса ----------------

@app.before_request
def guard():
    origin = request.headers.get("Origin", "").rstrip("/")
    print(
    "[LUNA CORS DEBUG]",
    "method=", request.method,
    "path=", request.path,
    "origin=", repr(origin),
    "allowed=", repr(sorted(config.CORS_ORIGINS)),
    flush=True
    )
    # CORS: разрешаем предварительные запросы только с доверенных сайтов.
    if origin and origin not in config.CORS_ORIGINS:
        abort(403)

    # Preflight OPTIONS не содержит пользовательской подписи.
    # Для разрешённого Origin возвращаем ответ до проверки авторизации.
    if request.method == "OPTIONS" and (
        request.path.startswith("/api/") or request.path.startswith("/blob/")
    ):
        if not origin:
            abort(403)
        return Response(status=204)

    ip = security.client_ip(request)
    g.ip = ip
    g.uid = None

    if not security.ip_allowed(ip):
        storage.audit("IP не в списке разрешённых", ip)
        abort(403)

    if security.is_banned(ip):
        abort(429)

    if not request.path.startswith("/api/"):
        return None

    if request.method != "POST":
        abort(405)

    if request.path in OPEN:
        if security.hit("auth:" + ip, 40, 3600):
            return err("Слишком много попыток с вашего адреса. Попробуйте через час", 429)
        return None

    uid, why = security.check_request(request)
    if not uid:
        security.bad_signature(ip, why)
        return err("Запрос отклонён: нет действительной подписи (" + why + ")", 401)

    g.uid = uid
    return None
    print(
        "[LUNA CORS DEBUG]",
        "method=", request.method,
        "path=", request.path,
        "origin=", repr(origin),
        "allowed=", repr(sorted(config.CORS_ORIGINS)),
        flush=True
    )

@app.after_request
def headers(resp):
    for k, v in security.SEC_HEADERS.items():
        resp.headers.setdefault(k, v)
    origin = request.headers.get("Origin", "").rstrip("/")
    if origin and origin in config.CORS_ORIGINS:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, X-Luna-Uid, X-Luna-Ts, X-Luna-Nonce, X-Luna-Sig, X-Blob-Type, X-Blob-Kind"
        )
        resp.headers["Access-Control-Expose-Headers"] = "X-Luna-Time"
        resp.headers["Access-Control-Max-Age"] = "600"
        resp.headers.add("Vary", "Origin")
        resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    if request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Luna-Time"] = str(int(time.time() * 1000))  # чтобы подпись не «устаревала» из-за неточных часов
    return resp


def body():
    try:
        d = json.loads(request.get_data(cache=True) or b"{}")
    except ValueError:
        abort(400)
    if not isinstance(d, dict):
        abort(400)
    return d


# ---------------- мониторинг хранилища ----------------
@app.get("/healthz")
def healthz():
    try:
        check = storage.health_check()
        ok = check == "ok"
        return jsonify({"ok": ok, "database": check, "database_backend": config.DB_BACKEND,
                        "persistent_storage": config.DB_BACKEND == "postgres"}), (200 if ok else 503)
    except Exception as exc:
        print(f"[LUNA HEALTH] {type(exc).__name__}: {exc}", flush=True)
        return jsonify({"ok": False, "database": "unavailable",
                        "database_backend": config.DB_BACKEND,
                        "persistent_storage": config.DB_BACKEND == "postgres"}), 503


@app.get("/")
def index():
    return jsonify({"service": "LunaHost", "status": "online", "health": "/healthz", "api": "/api"})


# ---------------- Аккаунты: ник / email / телефон + пароль ----------------
TELEGRAM_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{5,32}$")
EMAIL_RE = re.compile(r"^[^\s@]{1,64}@[^\s@.]+(?:\.[^\s@.]+)+$")
PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().-]{5,22}$")


def telegram_code_key(telegram_id):
    return "tg:" + str(telegram_id)


def telegram_link_hash(token):
    return security.code_hash("telegram-link", "start", str(token))


def get_telegram_link(token, purpose=None, verified=False):
    token = str(token or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{24,80}", token):
        return None
    row = storage.conn().execute(
        "SELECT * FROM telegram_links WHERE token_hash=?", (telegram_link_hash(token),)
    ).fetchone()
    if not row or row["expires"] < storage.now():
        return None
    if purpose and row["purpose"] != purpose:
        return None
    if verified and row["status"] != "verified":
        return None
    return row


def normalize_email(value):
    value = str(value or "").strip().lower()
    if not value:
        return ""
    return value if EMAIL_RE.fullmatch(value) else None


def normalize_phone(value):
    value = str(value or "").strip()
    if not value:
        return ""
    if not PHONE_RE.fullmatch(value):
        return None
    digits = re.sub(r"\D", "", value)
    if not 7 <= len(digits) <= 15:
        return None
    return digits


def normalize_telegram_username(value):
    value = str(value or "").strip().lstrip("@").strip()
    if not value:
        return ""
    return value if TELEGRAM_USERNAME_RE.fullmatch(value) else None


def find_account(identifier):
    raw = str(identifier or "").strip()
    if not raw:
        return None
    c = storage.conn()
    # An explicit @ selects a Luna nickname; otherwise detect email/phone first.
    if raw.startswith("@"):
        un = raw[1:].strip().lower()
        return c.execute("SELECT * FROM accounts WHERE username=?", (un,)).fetchone()
    email = normalize_email(raw)
    if email:
        return c.execute("SELECT * FROM accounts WHERE lower(email)=?", (email,)).fetchone()
    # Prefer a Luna nickname for plain alphanumeric input (numeric-only nicknames are valid).
    un = raw.lower()
    if not raw.startswith("+") and re.fullmatch(r"[A-Za-z0-9_.]{3,24}", raw):
        found = c.execute("SELECT * FROM accounts WHERE username=?", (un,)).fetchone()
        if found:
            return found
    phone = normalize_phone(raw)
    if phone:
        found = c.execute("SELECT * FROM accounts WHERE phone=?", (phone,)).fetchone()
        if found:
            return found
    return c.execute("SELECT * FROM accounts WHERE username=?", (un,)).fetchone()


def start_code(telegram_id, purpose):
    if not config.BOT_ENABLED:
        return False
    code = security.new_code()
    key = telegram_code_key(telegram_id)
    storage.conn().execute(
        "INSERT INTO codes VALUES(?,?,?,?,0) ON CONFLICT(email,purpose) DO UPDATE SET hash=excluded.hash,expires=excluded.expires,tries=0",
        (key, purpose, security.code_hash(key, purpose, code), storage.now() + config.CODE_TTL))
    try:
        telegram_bot.send_code(telegram_id, code, purpose)
        return True
    except telegram_bot.TelegramError as exc:
        storage.conn().execute("DELETE FROM codes WHERE email=? AND purpose=?", (key, purpose))
        print(f"[LUNA BOT] Could not deliver verification code: {exc}", flush=True)
        return False


def take_code(telegram_id, purpose, code):
    key = telegram_code_key(telegram_id)
    c = storage.conn()
    r = c.execute("SELECT hash,expires,tries FROM codes WHERE email=? AND purpose=?", (key, purpose)).fetchone()
    if not r or r["expires"] < storage.now():
        return "Код устарел — запросите новый в Telegram"
    if r["tries"] >= 5:
        c.execute("DELETE FROM codes WHERE email=? AND purpose=?", (key, purpose))
        return "Слишком много неверных попыток — запросите новый код"
    if not security.same(r["hash"], security.code_hash(key, purpose, str(code).strip())):
        c.execute("UPDATE codes SET tries=tries+1 WHERE email=? AND purpose=?", (key, purpose))
        return "Неверный код"
    c.execute("DELETE FROM codes WHERE email=? AND purpose=?", (key, purpose))
    return None


def handle_telegram_recovery_link(token, telegram_user):
    """Link Telegram to an already authenticated Luna account for password recovery only."""
    token_hash = telegram_link_hash(token)
    c = storage.conn()
    link = c.execute("SELECT * FROM telegram_links WHERE token_hash=?", (token_hash,)).fetchone()
    if not link or link["expires"] < storage.now() or link["purpose"] != "recovery_link":
        return "Эта ссылка устарела или недействительна. Вернитесь в настройки Luna и создайте новую."
    if link["status"] == "verified":
        return "✅ Telegram уже подключён для восстановления пароля. Можно вернуться в Luna."
    telegram_id = str(telegram_user.get("id") or "").strip()
    actual_username = str(telegram_user.get("username") or "").strip().lstrip("@").casefold()
    if not telegram_id.isdigit():
        return "Не удалось определить Telegram-аккаунт. Попробуйте ещё раз."
    if not actual_username or not security.same(actual_username, link["expected_username"].casefold()):
        return f"❌ Username не совпадает. Сейчас ваш Telegram username: @{actual_username or 'не задан'}. Вернитесь в Luna и укажите правильный username."
    owner = c.execute("SELECT uid FROM accounts WHERE telegram_id=?", (telegram_id,)).fetchone()
    if owner and owner["uid"] != link["account_uid"]:
        return "Этот Telegram уже привязан к другому аккаунту Luna."
    updated = c.execute("UPDATE accounts SET telegram_id=? WHERE uid=?", (telegram_id, link["account_uid"])).rowcount
    if not updated:
        return "Аккаунт Luna не найден. Войдите в него и создайте новую ссылку."
    c.execute("UPDATE telegram_links SET status='verified',telegram_id=?,actual_username=? WHERE token_hash=?",
              (telegram_id, actual_username, token_hash))
    storage.audit("Telegram подключён как способ восстановления пароля", uid=link["account_uid"])
    return "✅ Telegram подключён! Теперь через этого бота можно получить код, если вы забудете пароль Luna. Для обычного входа бот не нужен."


@app.post("/api/auth/login-info")
def auth_login_info():
    d = body()
    identifier = str(d.get("identifier", ""))[:254]
    if security.hit("login-lookup:" + g.ip, 15, 900):
        return err("Слишком много попыток. Попробуйте позже", 429)
    acc = find_account(identifier)
    if not acc:
        return err("Аккаунт не найден. Проверьте ник, почту или телефон", 404)
    identity = acc["auth_identity"] or acc["telegram_id"] or acc["uid"]
    return jsonify({"uid": acc["uid"], "auth_identity": identity})


@app.post("/api/auth/register")
def auth_register():
    d = body()
    un = str(d.get("username", "")).strip().lower().lstrip("@")
    name = str(d.get("name", "")).strip()[:32]
    uid = str(d.get("uid", ""))
    email = normalize_email(d.get("email"))
    phone = normalize_phone(d.get("phone"))
    telegram_username = normalize_telegram_username(d.get("telegram_username"))
    if not re.fullmatch(r"u[a-f0-9]{20}", uid):
        return err("Не удалось создать идентификатор аккаунта. Обновите страницу и попробуйте ещё раз")
    if not USER_RE.match(un):
        return err("Ник Luna: латиница, цифры, «_» и «.», от 3 до 24 символов")
    if not name:
        return err("Введите имя")
    if email is None:
        return err("Проверьте адрес Gmail или другой почты")
    if phone is None:
        return err("Проверьте номер телефона в международном формате")
    if telegram_username is None:
        return err("Проверьте Telegram username (от 5 до 32 символов)")
    try:
        sign_pub = security.clean_jwk(d.get("sign_pub"))
        pub = security.clean_jwk(d.get("pub"))
    except (ValueError, KeyError, TypeError):
        return err("Повреждённые ключи")
    vault, kid, auth = d.get("vault"), str(d.get("kid", ""))[:20], str(d.get("auth", ""))
    if not isinstance(vault, dict) or len(json.dumps(vault)) > 20000 or len(auth) < 20:
        return err("Повреждённые данные")
    c = storage.conn()
    if c.execute("SELECT 1 FROM accounts WHERE username=?", (un,)).fetchone():
        return err("Этот ник уже занят")
    if email and c.execute("SELECT 1 FROM accounts WHERE lower(email)=?", (email,)).fetchone():
        return err("Эта почта уже используется")
    if phone and c.execute("SELECT 1 FROM accounts WHERE phone=?", (phone,)).fetchone():
        return err("Этот номер уже используется")
    salt = secrets.token_hex(16)
    stored_email = email or f"no-email-{uid}@accounts.luna.invalid"
    try:
        c.execute(
            "INSERT INTO accounts(uid,email,username,auth_hash,auth_salt,sign_pub,vault,created,telegram_id,phone,auth_identity,telegram_username) VALUES(?,?,?,?,?,?,?,?,NULL,?,?,?)",
            (uid, stored_email, un, security.auth_hash(auth, salt), salt, json.dumps(sign_pub), json.dumps(vault), storage.now(), phone or None, uid, telegram_username or None))
    except Exception as exc:
        print(f"[LUNA AUTH] account insert failed: {type(exc).__name__}", flush=True)
        return err("Не удалось создать аккаунт: ник, почта или номер уже используются")
    t = int(time.time() * 1000)
    storage.put("users/" + uid, {"name": name, "user": un, "bio": "", "photo": None, "g": int(uid[1:5], 16) % 8,
                                 "banner": {"i": int(uid[5:9], 16) % 8}, "wear": None, "t": t, "seen": t,
                                 "pub": pub, "kid": kid, "pubs": {kid: pub}, "v": 4})
    storage.put("priv/" + uid, {"vault": vault, "stars": 0, "got": [], "close": [], "set": {}})
    storage.put("names/" + un, {"uid": uid})
    storage.audit("регистрация по нику и паролю", g.ip, uid)
    return jsonify({"uid": uid, "auth_identity": uid})


@app.post("/api/auth/login")
def auth_login():
    d = body()
    identifier = str(d.get("identifier", ""))[:254]
    acc = find_account(identifier)
    if not acc:
        return err("Неверный ник, почта, телефон или пароль", 401)
    if acc["locked_until"] > storage.now():
        return err(f"Аккаунт временно заблокирован. Подождите {acc['locked_until'] - storage.now()} с", 429)
    identity = acc["auth_identity"] or acc["telegram_id"] or acc["uid"]
    if not security.same(acc["auth_hash"], security.auth_hash(str(d.get("auth", "")), acc["auth_salt"])):
        fails = acc["fails"] + 1
        lock = storage.now() + min(3600, 30 * 2 ** max(0, fails - 3)) if fails >= 3 else 0
        storage.conn().execute("UPDATE accounts SET fails=?,locked_until=? WHERE uid=?", (fails, lock, acc["uid"]))
        storage.audit("неверный пароль", g.ip, acc["uid"])
        return err("Неверный ник, почта, телефон или пароль", 401)
    storage.conn().execute("UPDATE accounts SET fails=0,locked_until=0 WHERE uid=?", (acc["uid"],))
    storage.audit("вход по идентификатору и паролю", g.ip, acc["uid"])
    return jsonify({"uid": acc["uid"], "auth_identity": identity,
                    "vault": json.loads(acc["vault"]), "username": acc["username"]})


@app.post("/api/auth/forgot-start")
def auth_forgot_start():
    d = body()
    if security.hit("forgot:" + g.ip, 5, 900):
        return err("Слишком много запросов. Попробуйте позже", 429)
    acc = find_account(str(d.get("identifier", ""))[:254])
    if not acc:
        return err("Если аккаунт существует и Telegram подключён, код будет отправлен в LunaBot", 404)
    if not acc["telegram_id"]:
        return err("Для восстановления сначала нужно подключить @Luna_2Code_bot в настройках аккаунта. Если вы ещё можете войти, сделайте это в Настройки → Безопасность.", 400)
    if not config.BOT_ENABLED:
        return err("LunaBot временно недоступен. Попробуйте позже", 503)
    if security.hit("forgot-account:" + acc["uid"], 3, 3600):
        return err("Слишком много запросов для этого аккаунта. Попробуйте позже", 429)
    if not start_code(acc["telegram_id"], "reset"):
        return err("Не удалось отправить код. Откройте @Luna_2Code_bot и нажмите Start", 502)
    storage.audit("запрошен код восстановления пароля", g.ip, acc["uid"])
    return jsonify({"ok": True, "uid": acc["uid"], "auth_identity": acc["auth_identity"] or acc["telegram_id"] or acc["uid"]})


@app.post("/api/auth/forgot-reset")
def auth_forgot_reset():
    d = body()
    acc = find_account(str(d.get("identifier", ""))[:254])
    if not acc or not acc["telegram_id"]:
        return err("Не удалось подтвердить аккаунт. Проверьте данные и привязку Telegram", 400)
    bad = take_code(acc["telegram_id"], "reset", d.get("code"))
    if bad:
        return err(bad)
    vault, auth = d.get("vault"), str(d.get("auth", ""))
    if not isinstance(vault, dict) or len(json.dumps(vault)) > 20000 or len(auth) < 20:
        return err("Повреждённые данные восстановления")
    try:
        sign_pub = security.clean_jwk(d.get("sign_pub"))
        pub = security.clean_jwk(d.get("pub"))
    except (ValueError, KeyError, TypeError):
        return err("Повреждённые ключи шифрования")
    kid = str(d.get("kid", ""))[:20]
    salt = secrets.token_hex(16)
    storage.conn().execute(
        "UPDATE accounts SET auth_hash=?,auth_salt=?,vault=?,sign_pub=?,fails=0,locked_until=0 WHERE uid=?",
        (security.auth_hash(auth, salt), salt, json.dumps(vault), json.dumps(sign_pub), acc["uid"]))
    user = storage.get("users/" + acc["uid"]) or {}
    pubs = dict(user.get("pubs") or {})
    pubs[kid] = pub
    user.update({"pub": pub, "kid": kid, "pubs": pubs})
    storage.put("users/" + acc["uid"], user)
    priv = storage.get("priv/" + acc["uid"]) or {}
    priv["vault"] = vault
    storage.put("priv/" + acc["uid"], priv)
    storage.audit("пароль сброшен через Telegram", g.ip, acc["uid"])
    return jsonify({"ok": True, "uid": acc["uid"], "auth_identity": acc["auth_identity"] or acc["telegram_id"] or acc["uid"]})


@app.post("/api/account/identifiers")
def account_identifiers():
    d = body()
    acc = storage.conn().execute(
        "SELECT email,phone,telegram_id,telegram_username,uid FROM accounts WHERE uid=?", (g.uid,)
    ).fetchone()
    if not acc:
        return err("Аккаунт не найден", 404)
    if d.get("action", "get") == "get":
        email = acc["email"] or ""
        if email.endswith("@accounts.luna.invalid") or email.endswith("@telegram.local"):
            email = ""
        return jsonify({"uid": acc["uid"], "email": email, "phone": acc["phone"] or "",
                        "telegram_username": acc["telegram_username"] or "",
                        "telegram_linked": bool(acc["telegram_id"])})
    email = normalize_email(d.get("email"))
    phone = normalize_phone(d.get("phone"))
    telegram_username = normalize_telegram_username(d.get("telegram_username"))
    if email is None:
        return err("Проверьте адрес почты")
    if phone is None:
        return err("Проверьте номер телефона")
    if telegram_username is None:
        return err("Проверьте Telegram username (от 5 до 32 символов)")
    if email and storage.conn().execute("SELECT 1 FROM accounts WHERE lower(email)=? AND uid!=?", (email, g.uid)).fetchone():
        return err("Эта почта уже привязана к другому аккаунту")
    if phone and storage.conn().execute("SELECT 1 FROM accounts WHERE phone=? AND uid!=?", (phone, g.uid)).fetchone():
        return err("Этот номер уже привязан к другому аккаунту")
    stored_email = email or f"no-email-{g.uid}@accounts.luna.invalid"
    try:
        storage.conn().execute(
            "UPDATE accounts SET email=?,phone=?,telegram_username=? WHERE uid=?",
            (stored_email, phone or None, telegram_username or None, g.uid)
        )
    except Exception:
        return err("Не удалось сохранить контакты")
    storage.audit("обновлены login-идентификаторы", g.ip, g.uid)
    return jsonify({"ok": True, "uid": g.uid, "email": email or "", "phone": phone or "",
                    "telegram_username": telegram_username or "", "telegram_linked": bool(acc["telegram_id"])})


@app.post("/api/account/telegram-link")
def account_telegram_link():
    d = body()
    if not config.BOT_ENABLED or not config.BOT_USERNAME:
        return err("Бот не настроен. Проверьте BOT_TOKEN и BOT_USERNAME", 503)
    account = storage.conn().execute("SELECT telegram_username FROM accounts WHERE uid=?", (g.uid,)).fetchone()
    username = normalize_telegram_username(d.get("telegram_username") or (account["telegram_username"] if account else ""))
    if not username:
        return err("Сначала укажите и сохраните Telegram username в данных аккаунта")
    if security.hit("telegram-recovery-link:" + g.uid, 5, 3600):
        return err("Слишком много попыток. Попробуйте позже", 429)
    token = secrets.token_urlsafe(24)
    now = storage.now()
    c = storage.conn()
    c.execute("DELETE FROM telegram_links WHERE expires<?", (now,))
    c.execute(
        "INSERT INTO telegram_links(token_hash,expected_username,purpose,status,account_uid,created,expires) VALUES(?,?,?,'pending',?,?,?)",
        (telegram_link_hash(token), username.casefold(), "recovery_link", g.uid, now, now + config.BOT_LINK_TTL))
    return jsonify({"ok": True, "link_token": token,
                    "bot_url": f"https://t.me/{config.BOT_USERNAME}?start=link_{token}",
                    "expires_in": config.BOT_LINK_TTL})


@app.post("/api/account/telegram-link-status")
def account_telegram_link_status():
    d = body()
    link = get_telegram_link(d.get("link_token"), purpose="recovery_link")
    if not link or link["account_uid"] != g.uid:
        return err("Ссылка истекла или не принадлежит этому аккаунту", 410)
    return jsonify({"status": link["status"], "expires_in": max(0, link["expires"] - storage.now())})


@app.post("/api/bot/ask")
def bot_ask():
    if not config.BOT_WIDGET_ENABLED:
        return err("Помощник временно отключён", 503)
    if security.hit("assistant:" + g.ip, 12, 60):
        return err("Слишком много сообщений. Попробуйте чуть позже", 429)
    d = body()
    message = d.get("message")
    if not isinstance(message, str) or not message.strip() or len(message) > 1500:
        return err("Напишите вопрос до 1500 символов")
    history = d.get("history", [])
    if not isinstance(history, list):
        history = []
    return jsonify({"reply": assistant.ask_assistant(message, history)})


@app.post("/telegram/webhook/<secret>")
def telegram_webhook(secret):
    expected = config.BOT_WEBHOOK_SECRET
    provided = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not expected or not security.same(secret, expected) or not security.same(provided, expected):
        abort(403)
    if not config.BOT_ENABLED:
        return err("bot disabled", 503)
    try:
        update = request.get_json(silent=True) or {}
        telegram_bot.handle_update(update, assistant, handle_telegram_recovery_link)
    except telegram_bot.TelegramError as exc:
        print(f"[LUNA BOT] Webhook message failed: {exc}", flush=True)
    except Exception as exc:
        print(f"[LUNA BOT] Webhook handler error: {type(exc).__name__}", flush=True)
    return jsonify({"ok": True})


@app.post("/api/auth/password")
def auth_password():
    d = body()
    vault, auth = d.get("vault"), str(d.get("auth", ""))
    if not isinstance(vault, dict) or len(auth) < 20:
        return err("Повреждённые данные")
    account = storage.conn().execute("SELECT auth_hash,auth_salt FROM accounts WHERE uid=?", (g.uid,)).fetchone()
    if not account:
        return err("Аккаунт не найден", 404)
    current_auth = str(d.get("current_auth", ""))
    if len(current_auth) < 20 or not security.same(
        account["auth_hash"], security.auth_hash(current_auth, account["auth_salt"])
    ):
        return err("Текущий пароль не подтверждён", 401)
    salt = secrets.token_hex(16)
    storage.conn().execute("UPDATE accounts SET auth_hash=?,auth_salt=?,vault=? WHERE uid=?",
                           (security.auth_hash(auth, salt), salt, json.dumps(vault), g.uid))
    old = storage.get("priv/" + g.uid) or {}
    storage.put("priv/" + g.uid, {**old, "vault": vault})
    storage.audit("смена пароля", g.ip, g.uid)
    return jsonify({"ok": True})


@app.post("/api/auth/delete")
def auth_delete():
    uid = g.uid
    acc = storage.conn().execute("SELECT username FROM accounts WHERE uid=?", (uid,)).fetchone()
    for p in ("users/" + uid, "priv/" + uid, "names/" + (acc["username"] if acc else "-")):
        storage.delete(p)
    storage.conn().execute("DELETE FROM accounts WHERE uid=?", (uid,))
    storage.audit("аккаунт удалён", g.ip, uid)
    return jsonify({"ok": True})


# ---------------- база документов ----------------
def doc_path(d, key="path"):
    p = d.get(key)
    if not storage.valid_path(p, doc=True):
        abort(400)
    return p


def payload(d):
    data = d.get("data")
    if not isinstance(data, dict):
        abort(400)
    if len(json.dumps(data)) > config.MAX_JSON:
        abort(413)
    return data


def denied():
    d = request.get_json(silent=True) or {}
    storage.audit("отказано в доступе: " + request.path + " " + str(d.get("path") or d.get("coll")), g.ip, g.uid)
    return err("Нет доступа", 403)


@app.post("/api/db/get")
def db_get():
    p = doc_path(body())
    data = storage.get(p)
    if not rules.can_read(g.uid, p, data):
        return denied()
    return jsonify({"exists": data is not None, "data": data})


def match(doc, wh):
    for f, op, v in wh:
        x = doc.get(f)
        if op == "==" and x != v:
            return False
        if op == "array-contains" and not (isinstance(x, list) and v in x):
            return False
    return True


@app.post("/api/db/query")
def db_query():
    d = body()
    coll = d.get("coll")
    if not storage.valid_path(coll, doc=False):
        abort(400)
    wh = [w for w in (d.get("where") or []) if isinstance(w, list) and len(w) == 3 and w[1] in ("==", "array-contains")]
    rows = [(i, x) for i, x in storage.query(coll) if match(x, wh) and rules.can_read(g.uid, coll + "/" + i, x)]
    ob = d.get("orderBy")
    if isinstance(ob, list) and len(ob) == 2:
        rows.sort(key=lambda r: (r[1].get(ob[0]) is None, r[1].get(ob[0]) or 0), reverse=ob[1] == "desc")
    lim = d.get("limit")
    if isinstance(lim, int) and lim > 0:
        rows = rows[:lim]
    return jsonify({"docs": [{"id": i, "data": x} for i, x in rows]})


def write(p, new, op):
    if p.startswith("users/") and new is not None:
        un = str(new.get("user", "")).lower()
        acc = storage.conn().execute("SELECT username FROM accounts WHERE uid=?", (g.uid,)).fetchone()
        if acc and un and un != acc["username"]:
            if not USER_RE.match(un):
                return err("Ник Luna: латиница, цифры, «_» и «.», от 3 до 24 символов")
            try:
                storage.conn().execute("UPDATE accounts SET username=? WHERE uid=?", (un, g.uid))
            except Exception:
                return err("Это имя уже занято")
    if op == "delete":
        storage.delete(p)
    else:
        storage.put(p, new)
    return jsonify({"ok": True})


@app.post("/api/db/set")
def db_set():
    d = body()
    p, data = doc_path(d), payload(d)
    old = storage.get(p)
    if not rules.can_write(g.uid, p, old, data, "set"):
        return denied()
    return write(p, data, "set")


@app.post("/api/db/update")
def db_update():
    d = body()
    p, patch = doc_path(d), payload(d)
    old = storage.get(p)
    if old is None:
        storage.audit("нет документа: " + p, g.ip, g.uid)
        return err("Документа нет", 404)
    new = storage.merge(old, patch)
    if not rules.can_write(g.uid, p, old, new, "update"):
        return denied()
    return write(p, new, "update")


@app.post("/api/db/delete")
def db_delete():
    p = doc_path(body())
    old = storage.get(p)
    if old is None:
        return jsonify({"ok": True})
    if not rules.can_write(g.uid, p, old, None, "delete"):
        return denied()
    return write(p, None, "delete")


@app.post("/api/db/add")
def db_add():
    d = body()
    coll = d.get("coll")
    if not storage.valid_path(coll, doc=False):
        abort(400)
    data = payload(d)
    p = coll + "/" + secrets.token_urlsafe(15).replace("-", "a").replace("_", "b")
    if not rules.can_write(g.uid, p, None, data, "set"):
        return denied()
    storage.put(p, data)
    return jsonify({"id": p.rsplit("/", 1)[1]})


def visible(uid, path):
    p = path.split("/")
    if p[0] == "priv":
        return len(p) > 1 and p[1] == uid
    if p[0] == "rooms" and len(p) > 2:
        room = storage.get("rooms/" + p[1])
        return rules.member(room, uid) or bool(room and room.get("pub"))
    return True


@app.post("/api/db/changes")
def db_changes():
    since = body().get("since")
    since = since if isinstance(since, int) and since >= 0 else storage.seq()
    pres_v = body().get("pv", 0)
    deadline = time.time() + 20
    while True:
        cur = storage.seq()
        if cur > since or PRES_V[0] != pres_v or time.time() > deadline:
            break
        with storage.changed:
            storage.changed.wait(timeout=2)
    paths = [x for x in storage.changes_since(since) if visible(g.uid, x)] if cur > since else []
    with PRES_LOCK:
        n = time.time()
        peers = {u: v for u, v in PRESENCE.items() if n - v["t"] < 70 and not v.get("hidden")}
    if secrets.randbelow(50) == 0:
        storage.housekeeping()
    return jsonify({"seq": cur, "paths": paths, "pv": PRES_V[0], "peers": peers})


PRES_V = [0]


@app.post("/api/presence")
def presence():
    d = body()
    with PRES_LOCK:
        typing = d.get("typing") if isinstance(d.get("typing"), str) and len(d.get("typing")) < 120 else None
        old = PRESENCE.get(g.uid, {})
        PRESENCE[g.uid] = {"t": time.time(), "typing": typing, "hidden": bool(d.get("hidden"))}
        if old.get("typing") != typing or old.get("hidden") != bool(d.get("hidden")) or not old:
            PRES_V[0] += 1
    storage._notify()
    return jsonify({"ok": True})


# ---------------- файлы: видео баннера и истории ----------------
CTYPES = {"video/mp4", "video/webm", "video/quicktime", "application/octet-stream", "image/jpeg", "image/png", "image/webp"}


@app.post("/api/blob")
def blob_put():
    ctype = request.headers.get("X-Blob-Type", "application/octet-stream")
    kind = request.headers.get("X-Blob-Kind", "file")
    if ctype not in CTYPES or kind not in ("banner", "story", "file"):
        return err("Такой тип файла не поддерживается")
    data = request.get_data(cache=True)
    if not data or len(data) > config.MAX_BLOB:
        return err("Файл слишком большой (до 25 МБ)", 413)
    if security.hit("blob:" + g.uid, 30, 3600):
        return err("Слишком много загрузок, попробуйте позже", 429)
    if storage.blob_usage() + len(data) > config.MAX_BLOB_TOTAL:
        return err("Хранилище вложений почти заполнено. Удалите ненужные файлы или увеличьте квоту базы.", 507)
    if storage.blob_usage(g.uid) + len(data) > config.MAX_BLOB_PER_USER:
        return err("Достигнут лимит вложений этого аккаунта.", 413)
    bid = secrets.token_urlsafe(24)
    storage.put_blob(bid, g.uid, ctype, len(data), kind, data)
    return jsonify({"id": bid, "url": "/blob/" + bid})


@app.get("/blob/<bid>")
def blob_get(bid):
    if not re.fullmatch(r"[A-Za-z0-9_\-]{20,64}", bid):
        abort(404)
    item = storage.get_blob(bid)
    if not item:
        abort(404)
    ctype, data = item
    resp = Response(data, mimetype=ctype)
    resp.headers["Content-Disposition"] = "inline"
    resp.headers["Cache-Control"] = "public, max-age=86400, immutable"
    # Media is loaded by the separate static Site origin, not by this App origin.
    resp.headers["Cross-Origin-Resource-Policy"] = "cross-origin"
    return resp


@app.errorhandler(413)
def too_big(_):
    return err("Слишком большой запрос", 413)


if __name__ == "__main__":
    print(f"\n  🌙 Луна запущена: http://{config.HOST}:{config.PORT}\n")
    if not config.BOT_ENABLED:
        print("  ⚠ Telegram-бот не настроен: заполните bot_settings.txt.\n")
    try:
        from waitress import serve
        serve(app, host=config.HOST, port=config.PORT, threads=16)
    except ImportError:
        app.run(host=config.HOST, port=config.PORT, threaded=True)
