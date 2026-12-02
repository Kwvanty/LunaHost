"""LunaHost configuration for Hostless and local development."""
import os
import secrets
from pathlib import Path

BASE = Path(__file__).resolve().parent


def _parse_kv(path: Path):
    values = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def _load_env_file():
    for key, value in _parse_kv(BASE / ".env").items():
        os.environ.setdefault(key, value)


def _load_bot_settings():
    candidates = []
    custom = os.environ.get("LUNA_BOT_SETTINGS_FILE", "").strip()
    if custom:
        candidates.append(Path(custom))
    candidates.extend([Path("/etc/secrets/bot_settings.txt"), BASE / "bot_settings.txt"])
    for path in candidates:
        values = _parse_kv(path)
        if values:
            return values
    return {}


_load_env_file()
_BOT = _load_bot_settings()


def setting(name, default=""):
    return os.environ.get(name, _BOT.get(name, default)).strip()


DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://"):]
DB_BACKEND = "postgres" if DATABASE_URL else "sqlite"

# Hostless Apps have a read-only application filesystem. PostgreSQL is therefore
# mandatory in production; SQLite remains available only for local development.
_ON_HOSTLESS = bool(os.environ.get("LUNA_HOSTLESS") == "1" or os.environ.get("HOSTLESS_APP_ID") or os.environ.get("HOSTLESS_SERVICE_ID") or os.environ.get("HOSTLESS"))
if _ON_HOSTLESS and DB_BACKEND != "postgres":
    raise RuntimeError(
        "LunaHost requires Hostless PostgreSQL. Link a PostgreSQL database to this App "
        "so Hostless provides DATABASE_URL, then redeploy."
    )

DATA_DIR = Path(os.environ.get("LUNA_LOCAL_DATA", "/tmp/luna-data")).expanduser()
DB_PATH = DATA_DIR / "luna.sqlite3"

if DB_BACKEND == "sqlite":
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    (DATA_DIR / "blobs").mkdir(parents=True, exist_ok=True)
    DATA_PERSISTENT = False
else:
    DATA_PERSISTENT = True

# Keep this value stable across deployments. The old SQLite installation used
# the contents of secret.key as an ASCII string; reuse that exact value when
# migrating an existing database so old password hashes remain verifiable.
_LUNA_SECRET = os.environ.get("LUNA_SECRET", "").strip()
if DB_BACKEND == "postgres" and not _LUNA_SECRET:
    raise RuntimeError(
        "LUNA_SECRET is required when using PostgreSQL. Generate one once and "
        "save it as a Hostless secret/environment variable. Do not rotate it after launch."
    )
if _LUNA_SECRET:
    SECRET = _LUNA_SECRET.encode("utf-8")
else:
    secret_file = DATA_DIR / "secret.key"
    if not secret_file.exists():
        secret_file.write_text(secrets.token_hex(32), encoding="utf-8")
        try:
            os.chmod(secret_file, 0o600)
        except OSError:
            pass
    SECRET = secret_file.read_text(encoding="utf-8").strip().encode("utf-8")

HOST = os.environ.get("LUNA_HOST", "0.0.0.0" if _ON_HOSTLESS else "127.0.0.1")
PORT = int(os.environ.get("PORT", os.environ.get("LUNA_PORT", "5000")))
TRUST_PROXY = os.environ.get("LUNA_TRUST_PROXY", "1" if _ON_HOSTLESS else "0") == "1"

ADMIN_UID = os.environ.get("LUNA_ADMIN_UID", "").strip()
BOT_LINK_URL = "https://t.me/Luna_2Code_bot"
BOT_TOKEN = setting("BOT_TOKEN") or setting("TELEGRAM_BOT_TOKEN")
BOT_USERNAME = setting("BOT_USERNAME").lstrip("@").strip() or "Luna_2Code_bot"
BOT_PUBLIC_URL = setting("PUBLIC_URL").rstrip("/")
BOT_WEBHOOK_SECRET = setting("WEBHOOK_SECRET")
BOT_ENABLED = bool(BOT_TOKEN)
BOT_CODE_TTL = max(120, min(1800, int(setting("CODE_TTL_SECONDS", "600") or "600")))
BOT_LINK_TTL = max(300, min(3600, int(setting("LINK_TTL_SECONDS", "900") or "900")))
BOT_NAME = setting("BOT_NAME", "Луна") or "Луна"
BOT_WIDGET_ENABLED = setting("BOT_WIDGET_ENABLED", "1") != "0"

CORS_ORIGINS = {
    value.strip().rstrip("/")
    for value in os.environ.get("LUNA_CORS_ORIGINS", "").split(",")
    if value.strip()
}

ALLOWED_IPS = [x.strip() for x in os.environ.get("LUNA_ALLOWED_IPS", "").split(",") if x.strip()]
MAX_JSON = 2 * 1024 * 1024
MAX_BLOB = 25 * 1024 * 1024
MAX_BLOB_TOTAL = 160 * 1024 * 1024  # Conservative ceiling for small shared PostgreSQL quotas.
MAX_BLOB_PER_USER = 30 * 1024 * 1024
CODE_TTL = BOT_CODE_TTL
SIG_WINDOW = 120
