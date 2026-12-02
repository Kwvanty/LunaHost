"""LunaHost storage layer.

Hostless production: managed PostgreSQL (DATABASE_URL), including binary blobs.
Local development: SQLite with files under LUNA_LOCAL_DATA.
"""
import json
import re
import sqlite3
import threading
import time
from pathlib import Path

import config

_local = threading.local()
_lock = threading.Lock()
changed = threading.Condition()


class HybridRow(dict):
    """A row that supports both row['column'] and row[0] access."""
    def __init__(self, names, values):
        super().__init__(zip(names, values))
        self._values = tuple(values)

    def __getitem__(self, key):
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


def _pg_row_factory(cursor):
    # DDL/maintenance statements may not return a result set.
    if cursor.description is None:
        return lambda values: values
    names = [column.name for column in cursor.description]
    return lambda values: HybridRow(names, values)


class PgConnection:
    def __init__(self, connection):
        self.raw = connection

    def execute(self, sql, params=()):
        statement = str(sql).strip()
        if statement.upper() == "BEGIN IMMEDIATE":
            statement = "BEGIN"
        if statement.upper().startswith("PRAGMA"):
            raise RuntimeError(f"SQLite-only PRAGMA used with PostgreSQL: {statement}")
        statement = re.sub(r"\?", "%s", statement)
        return self.raw.execute(statement, params or ())

    def close(self):
        self.raw.close()


SQLITE_SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY, coll TEXT NOT NULL, data TEXT NOT NULL, seq INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS docs_coll ON docs(coll);
CREATE TABLE IF NOT EXISTS tomb(path TEXT PRIMARY KEY, coll TEXT NOT NULL, seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS counter(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL);
INSERT OR IGNORE INTO counter VALUES(1,0);
CREATE TABLE IF NOT EXISTS accounts(
  uid TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL,
  auth_hash TEXT NOT NULL, auth_salt TEXT NOT NULL, sign_pub TEXT NOT NULL, vault TEXT NOT NULL,
  created INTEGER NOT NULL, fails INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0,
  telegram_id TEXT, phone TEXT, auth_identity TEXT, telegram_username TEXT);
CREATE TABLE IF NOT EXISTS codes(email TEXT NOT NULL, purpose TEXT NOT NULL, hash TEXT NOT NULL,
  expires INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(email,purpose));
CREATE TABLE IF NOT EXISTS telegram_links(
  token_hash TEXT PRIMARY KEY, expected_username TEXT NOT NULL, purpose TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', telegram_id TEXT, actual_username TEXT,
  account_uid TEXT, created INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS telegram_links_expiry ON telegram_links(expires);
CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, t INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS hits(key TEXT NOT NULL, t INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS hits_key ON hits(key,t);
CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, until INTEGER NOT NULL, reason TEXT);
CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, owner TEXT NOT NULL, ctype TEXT NOT NULL,
  size INTEGER NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL, data BLOB);
CREATE TABLE IF NOT EXISTS audit(t INTEGER NOT NULL, ip TEXT, uid TEXT, event TEXT NOT NULL);
"""

POSTGRES_SCHEMA = [
    "CREATE TABLE IF NOT EXISTS docs(path TEXT PRIMARY KEY, coll TEXT NOT NULL, data TEXT NOT NULL, seq BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS docs_coll ON docs(coll)",
    "CREATE TABLE IF NOT EXISTS tomb(path TEXT PRIMARY KEY, coll TEXT NOT NULL, seq BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS counter(id INTEGER PRIMARY KEY CHECK(id=1), seq BIGINT NOT NULL)",
    "INSERT INTO counter(id,seq) VALUES(1,0) ON CONFLICT(id) DO NOTHING",
    "CREATE TABLE IF NOT EXISTS accounts(uid TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL, auth_hash TEXT NOT NULL, auth_salt TEXT NOT NULL, sign_pub TEXT NOT NULL, vault TEXT NOT NULL, created BIGINT NOT NULL, fails INTEGER NOT NULL DEFAULT 0, locked_until BIGINT NOT NULL DEFAULT 0, telegram_id TEXT, phone TEXT, auth_identity TEXT, telegram_username TEXT)",
    "CREATE TABLE IF NOT EXISTS codes(email TEXT NOT NULL, purpose TEXT NOT NULL, hash TEXT NOT NULL, expires BIGINT NOT NULL, tries INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(email,purpose))",
    "CREATE TABLE IF NOT EXISTS telegram_links(token_hash TEXT PRIMARY KEY, expected_username TEXT NOT NULL, purpose TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', telegram_id TEXT, actual_username TEXT, account_uid TEXT, created BIGINT NOT NULL, expires BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS telegram_links_expiry ON telegram_links(expires)",
    "CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, t BIGINT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS hits(key TEXT NOT NULL, t BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS hits_key ON hits(key,t)",
    'CREATE TABLE IF NOT EXISTS bans(ip TEXT PRIMARY KEY, until_ts BIGINT NOT NULL, reason TEXT)',
    "CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, owner TEXT NOT NULL, ctype TEXT NOT NULL, size BIGINT NOT NULL, kind TEXT NOT NULL, created BIGINT NOT NULL, data BYTEA)",
    "CREATE TABLE IF NOT EXISTS audit(t BIGINT NOT NULL, ip TEXT, uid TEXT, event TEXT NOT NULL)",
    "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS telegram_id TEXT",
    "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS phone TEXT",
    "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS auth_identity TEXT",
    "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS telegram_username TEXT",
    "ALTER TABLE telegram_links ADD COLUMN IF NOT EXISTS account_uid TEXT",
    "ALTER TABLE blobs ADD COLUMN IF NOT EXISTS data BYTEA",
    "UPDATE accounts SET auth_identity=COALESCE(NULLIF(telegram_id,''),uid) WHERE auth_identity IS NULL OR auth_identity=''",
    "CREATE INDEX IF NOT EXISTS accounts_email_lower_idx ON accounts(lower(email))",
    "CREATE UNIQUE INDEX IF NOT EXISTS accounts_telegram_id_uq ON accounts(telegram_id) WHERE telegram_id IS NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS accounts_phone_uq ON accounts(phone) WHERE phone IS NOT NULL AND phone<>''",
]


def conn():
    current = getattr(_local, "c", None)
    if current is not None:
        try:
            if config.DB_BACKEND == "postgres":
                if not current.raw.closed:
                    return current
            else:
                return current
        except Exception:
            pass
        current = None
    if config.DB_BACKEND == "postgres":
        try:
            import psycopg
        except ImportError as exc:
            raise RuntimeError("Install psycopg[binary] to use Hostless PostgreSQL") from exc
        raw = psycopg.connect(
            config.DATABASE_URL,
            autocommit=True,
            row_factory=_pg_row_factory,
            prepare_threshold=None,
            connect_timeout=15,
        )
        current = PgConnection(raw)
    else:
        raw = sqlite3.connect(config.DB_PATH, timeout=20, isolation_level=None, check_same_thread=False)
        raw.row_factory = sqlite3.Row
        raw.execute("PRAGMA busy_timeout=20000")
        raw.execute("PRAGMA foreign_keys=ON")
        raw.execute("PRAGMA synchronous=FULL")
        raw.execute("PRAGMA temp_store=MEMORY")
        raw.execute("PRAGMA wal_autocheckpoint=1000")
        current = raw
    _local.c = current
    return current


def init():
    c = conn()
    if config.DB_BACKEND == "postgres":
        for statement in POSTGRES_SCHEMA:
            c.execute(statement)
    else:
        c.executescript(SQLITE_SCHEMA)
        columns = {row[1] for row in c.execute("PRAGMA table_info(accounts)").fetchall()}
        for name, declaration in (("telegram_id", "TEXT"), ("phone", "TEXT"), ("auth_identity", "TEXT"), ("telegram_username", "TEXT")):
            if name not in columns:
                c.execute(f"ALTER TABLE accounts ADD COLUMN {name} {declaration}")
        c.execute("UPDATE accounts SET auth_identity=COALESCE(NULLIF(telegram_id,''),uid) WHERE auth_identity IS NULL OR auth_identity=''")
        c.execute("CREATE INDEX IF NOT EXISTS accounts_email_lower_idx ON accounts(lower(email))")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS accounts_telegram_id_uq ON accounts(telegram_id) WHERE telegram_id IS NOT NULL")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS accounts_phone_uq ON accounts(phone) WHERE phone IS NOT NULL AND phone!=''")
        link_columns = {row[1] for row in c.execute("PRAGMA table_info(telegram_links)").fetchall()}
        if "account_uid" not in link_columns:
            c.execute("ALTER TABLE telegram_links ADD COLUMN account_uid TEXT")
        blob_columns = {row[1] for row in c.execute("PRAGMA table_info(blobs)").fetchall()}
        if "data" not in blob_columns:
            c.execute("ALTER TABLE blobs ADD COLUMN data BLOB")
        c.execute("CREATE INDEX IF NOT EXISTS telegram_links_expiry ON telegram_links(expires)")


def health_check():
    if config.DB_BACKEND == "postgres":
        row = conn().execute("SELECT 1").fetchone()
        return "ok" if row and row[0] == 1 else "unavailable"
    return conn().execute("PRAGMA quick_check(1)").fetchone()[0]


def now():
    return int(time.time())


def coll_of(path):
    return path.rsplit("/", 1)[0] if "/" in path else ""


def valid_path(path, doc=True):
    if not isinstance(path, str) or len(path) > 300:
        return False
    parts = path.split("/")
    if any(not p or len(p) > 120 or p in (".", "..") for p in parts):
        return False
    if any(not all(ch.isalnum() or ch in "-_." for ch in p) for p in parts):
        return False
    return (len(parts) % 2 == 0) if doc else (len(parts) % 2 == 1)


def _bump(c):
    # RETURNING makes the sequence assignment atomic across concurrent writers.
    row = c.execute("UPDATE counter SET seq=seq+1 WHERE id=? RETURNING seq", (1,)).fetchone()
    if not row:
        raise RuntimeError("Luna change counter is missing")
    return row[0]


def get(path):
    r = conn().execute("SELECT data FROM docs WHERE path=?", (path,)).fetchone()
    return json.loads(r[0]) if r else None


def query(coll):
    rows = conn().execute("SELECT path,data FROM docs WHERE coll=?", (coll,)).fetchall()
    return [(r[0].rsplit("/", 1)[1], json.loads(r[1])) for r in rows]


def put(path, data):
    with _lock:
        c = conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            s = _bump(c)
            c.execute("INSERT INTO docs(path,coll,data,seq) VALUES(?,?,?,?) ON CONFLICT(path) DO UPDATE SET data=excluded.data,seq=excluded.seq",
                      (path, coll_of(path), json.dumps(data, ensure_ascii=False, separators=(",", ":")), s))
            c.execute("DELETE FROM tomb WHERE path=?", (path,))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
    _notify()


def delete(path):
    with _lock:
        c = conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            s = _bump(c)
            c.execute("DELETE FROM docs WHERE path=? OR substr(path,1,?)=?", (path, len(path) + 1, path + "/"))
            c.execute("INSERT INTO tomb(path,coll,seq) VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET seq=excluded.seq",
                      (path, coll_of(path), s))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
    _notify()


def seq():
    return conn().execute("SELECT seq FROM counter WHERE id=?", (1,)).fetchone()[0]


def changes_since(since, limit=500):
    c = conn()
    a = c.execute("SELECT path,seq FROM docs WHERE seq>? ORDER BY seq LIMIT ?", (since, limit)).fetchall()
    b = c.execute("SELECT path,seq FROM tomb WHERE seq>? ORDER BY seq LIMIT ?", (since, limit)).fetchall()
    return [r[0] for r in a] + [r[0] for r in b]


def _notify():
    with changed:
        changed.notify_all()


def merge(old, patch):
    out = dict(old or {})
    for k, v in patch.items():
        if isinstance(v, dict) and v and isinstance(out.get(k), dict):
            out[k] = merge(out[k], v)
        else:
            out[k] = v
    return out


def audit(event, ip=None, uid=None):
    try:
        conn().execute("INSERT INTO audit VALUES(?,?,?,?)", (now(), ip, uid, event[:300]))
    except Exception:
        pass


def put_blob(bid, owner, ctype, size, kind, data):
    if config.DB_BACKEND == "postgres":
        conn().execute("INSERT INTO blobs(id,owner,ctype,size,kind,created,data) VALUES(?,?,?,?,?,?,?)",
                       (bid, owner, ctype, size, kind, now(), data))
    else:
        path = config.DATA_DIR / "blobs" / bid
        path.write_bytes(data)
        conn().execute("INSERT INTO blobs(id,owner,ctype,size,kind,created,data) VALUES(?,?,?,?,?,?,NULL)",
                       (bid, owner, ctype, size, kind, now()))


def get_blob(bid):
    row = conn().execute("SELECT ctype,data FROM blobs WHERE id=?", (bid,)).fetchone()
    if not row:
        return None
    if config.DB_BACKEND == "postgres":
        return row["ctype"], bytes(row["data"] or b"")
    if row["data"] is not None:
        return row["ctype"], bytes(row["data"])
    path = config.DATA_DIR / "blobs" / bid
    try:
        return row["ctype"], path.read_bytes()
    except OSError:
        return None


def blob_usage(owner=None):
    if owner:
        row = conn().execute("SELECT COALESCE(SUM(size),0) FROM blobs WHERE owner=?", (owner,)).fetchone()
    else:
        row = conn().execute("SELECT COALESCE(SUM(size),0) FROM blobs", ()).fetchone()
    return int(row[0] or 0)


def delete_blob(bid):
    if config.DB_BACKEND == "sqlite":
        try:
            (config.DATA_DIR / "blobs" / bid).unlink()
        except FileNotFoundError:
            pass
    conn().execute("DELETE FROM blobs WHERE id=?", (bid,))


def housekeeping():
    t = now()
    c = conn()
    c.execute("DELETE FROM nonces WHERE t<?", (t - 600,))
    c.execute("DELETE FROM hits WHERE t<?", (t - 3600,))
    c.execute("DELETE FROM codes WHERE expires<?", (t,))
    c.execute("DELETE FROM telegram_links WHERE expires<? OR created<?", (t, t - 86400))
    c.execute("DELETE FROM bans WHERE until_ts<?" if config.DB_BACKEND == "postgres" else "DELETE FROM bans WHERE until<?", (t,))
    c.execute("DELETE FROM tomb WHERE seq < (SELECT seq FROM counter)-100000")
    old = c.execute("SELECT id FROM blobs WHERE kind='story' AND created<?", (t - 72 * 3600,)).fetchall()
    for row in old:
        delete_blob(row[0])
