"""Луна · защита.

Виртуальная подпись: у каждого пользователя есть личный ключ подписи
(ECDSA P-256). Он создаётся в браузере, хранится только в зашифрованном
паролем «сейфе» и никогда не попадает на сервер в открытом виде.
Сервер знает лишь открытую половину ключа и проверяет ею каждый запрос.
Запрос без верной подписи отклоняется, а IP, который шлёт такие запросы,
временно блокируется.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

import config
import storage


def b64d(s):
    s = s.replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))


def jwk_to_pub(jwk):
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("bad key")
    x = int.from_bytes(b64d(jwk["x"]), "big")
    y = int.from_bytes(b64d(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def clean_jwk(jwk):
    jwk_to_pub(jwk)  # проверка, что точка лежит на кривой
    return {"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]}


def verify_sig(pub_jwk, message: bytes, sig_b64: str) -> bool:
    try:
        raw = b64d(sig_b64)
        if len(raw) != 64:
            return False
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        jwk_to_pub(pub_jwk).verify(der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


def signed_message(method, path, ts, nonce, body: bytes) -> bytes:
    return f"{method}\n{path}\n{ts}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()


def check_request(req):
    """Возвращает uid, если запрос подписан владельцем аккаунта, иначе None и причину."""
    uid = req.headers.get("X-Luna-Uid", "")
    ts = req.headers.get("X-Luna-Ts", "")
    nonce = req.headers.get("X-Luna-Nonce", "")
    sig = req.headers.get("X-Luna-Sig", "")
    if not (uid and ts and nonce and sig) or len(nonce) > 64 or len(uid) > 64:
        return None, "нет подписи"
    try:
        t = int(ts) / 1000
    except ValueError:
        return None, "неверное время"
    if abs(time.time() - t) > config.SIG_WINDOW:
        return None, "подпись устарела"
    row = storage.conn().execute("SELECT sign_pub FROM accounts WHERE uid=?", (uid,)).fetchone()
    if not row:
        return None, "неизвестный аккаунт"
    body = req.get_data(cache=True)
    if not verify_sig(json.loads(row[0]), signed_message(req.method, req.path, ts, nonce, body), sig):
        return None, "подпись не совпала"
    try:  # каждую подпись можно использовать один раз
        storage.conn().execute("INSERT INTO nonces VALUES(?,?)", (uid + ":" + nonce, storage.now()))
    except Exception:
        return None, "повтор запроса"
    return uid, None


# ---------- IP ----------
def client_ip(req):
    if config.TRUST_PROXY and req.headers.get("X-Forwarded-For"):
        return req.headers["X-Forwarded-For"].split(",")[0].strip()
    return req.remote_addr or "?"


def ip_allowed(ip):
    if not config.ALLOWED_IPS:
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in config.ALLOWED_IPS:
        try:
            if a in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def is_banned(ip):
    column = "until_ts" if config.DB_BACKEND == "postgres" else "until"
    r = storage.conn().execute(f"SELECT {column} FROM bans WHERE ip=?", (ip,)).fetchone()
    return bool(r and r[0] > storage.now())


def ban(ip, minutes, reason):
    until = storage.now() + minutes * 60
    if config.DB_BACKEND == "postgres":
        storage.conn().execute(
            "INSERT INTO bans(ip,until_ts,reason) VALUES(?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET until_ts=excluded.until_ts,reason=excluded.reason",
            (ip, until, reason),
        )
    else:
        storage.conn().execute(
            "INSERT INTO bans(ip,until,reason) VALUES(?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET until=excluded.until,reason=excluded.reason",
            (ip, until, reason),
        )
    storage.audit("ban " + reason, ip)


def hit(key, limit, window):
    """Счётчик попыток. True — если лимит превышен."""
    c = storage.conn()
    t = storage.now()
    c.execute("INSERT INTO hits VALUES(?,?)", (key, t))
    n = c.execute("SELECT COUNT(*) FROM hits WHERE key=? AND t>?", (key, t - window)).fetchone()[0]
    return n > limit


def bad_signature(ip, reason):
    storage.audit("отклонён запрос без подписи: " + reason, ip)
    if hit("badsig:" + ip, 15, 600):
        ban(ip, 30, "много запросов без подписи")


# ---------- коды и пароли ----------
def code_hash(email, purpose, code):
    return hmac.new(config.SECRET, f"{email}|{purpose}|{code}".encode(), hashlib.sha256).hexdigest()


def new_code():
    return f"{secrets.randbelow(1_000_000):06d}"


def auth_hash(auth_key: str, salt: str) -> str:
    """auth_key — производный ключ от пароля, вычисленный в браузере. Сам пароль сервер не видит."""
    return hashlib.scrypt(auth_key.encode(), salt=bytes.fromhex(salt) + config.SECRET, n=2 ** 14, r=8, p=1, dklen=32).hex()


def same(a, b):
    return hmac.compare_digest(str(a), str(b))


SEC_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                               "font-src https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob: data:; "
                               "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
}
