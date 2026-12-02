"""One-time migration from a backed-up Luna SQLite database to Hostless PostgreSQL.

Run from this folder after setting DATABASE_URL and LUNA_SECRET.
Usage: python migrate_sqlite_to_postgres.py /path/to/luna.sqlite3 --blob-dir /path/to/blobs
"""
import argparse
import sqlite3
from pathlib import Path

import config
import storage


def source_rows(db, table):
    try:
        return db.execute(f'SELECT * FROM "{table}"').fetchall(), [x[1] for x in db.execute(f'PRAGMA table_info("{table}")')]
    except sqlite3.Error:
        return [], []


def main():
    parser = argparse.ArgumentParser(description="Copy Luna data from SQLite into Hostless PostgreSQL")
    parser.add_argument("sqlite_file", help="Path to the backed-up luna.sqlite3")
    parser.add_argument("--blob-dir", default="", help="Directory containing the old blobs/ files")
    args = parser.parse_args()
    source_path = Path(args.sqlite_file).expanduser().resolve()
    if not source_path.is_file():
        raise SystemExit(f"SQLite database not found: {source_path}")
    if config.DB_BACKEND != "postgres":
        raise SystemExit("DATABASE_URL must point to the Hostless PostgreSQL database")

    source = sqlite3.connect(str(source_path))
    source.row_factory = sqlite3.Row
    blob_dir = Path(args.blob_dir).expanduser().resolve() if args.blob_dir else source_path.parent / "blobs"
    storage.init()
    target = storage.conn()

    # Data-only tables. Existing destination rows are never overwritten.
    simple = {
        "docs": ["path", "coll", "data", "seq"],
        "tomb": ["path", "coll", "seq"],
        "codes": ["email", "purpose", "hash", "expires", "tries"],
        "telegram_links": ["token_hash", "expected_username", "purpose", "status", "telegram_id", "actual_username", "account_uid", "created", "expires"],
        "nonces": ["nonce", "t"],
        "hits": ["key", "t"],
        "audit": ["t", "ip", "uid", "event"],
    }
    copied = {}
    for table, columns in simple.items():
        rows, available = source_rows(source, table)
        if not available:
            continue
        columns = [name for name in columns if name in available]
        if not columns:
            continue
        names = ",".join(columns)
        marks = ",".join(["?"] * len(columns))
        for row in rows:
            values = [row[name] if name in row.keys() else None for name in columns]
            target.execute(f"INSERT INTO {table}({names}) VALUES({marks}) ON CONFLICT DO NOTHING", values)
        copied[table] = len(rows)

    rows, cols = source_rows(source, "accounts")
    if cols:
        for row in rows:
            data = {k: row[k] for k in row.keys()}
            vals = [data.get(k) for k in ("uid", "email", "username", "auth_hash", "auth_salt", "sign_pub", "vault", "created", "fails", "locked_until", "telegram_id", "phone", "auth_identity", "telegram_username")]
            if vals[8] is None: vals[8] = 0
            if vals[9] is None: vals[9] = 0
            if vals[12] is None: vals[12] = vals[0]
            target.execute("INSERT INTO accounts(uid,email,username,auth_hash,auth_salt,sign_pub,vault,created,fails,locked_until,telegram_id,phone,auth_identity,telegram_username) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(uid) DO NOTHING", vals)
        copied["accounts"] = len(rows)

    rows, cols = source_rows(source, "bans")
    if cols:
        for row in rows:
            values = (row["ip"], row["until"], row["reason"])
            target.execute("INSERT INTO bans(ip,until_ts,reason) VALUES(?,?,?) ON CONFLICT(ip) DO NOTHING", values)
        copied["bans"] = len(rows)

    rows, cols = source_rows(source, "counter")
    if rows:
        seq = max(int(row["seq"]) for row in rows)
        target.execute("INSERT INTO counter(id,seq) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET seq=GREATEST(counter.seq,EXCLUDED.seq)", (seq,))
        copied["counter"] = 1

    rows, cols = source_rows(source, "blobs")
    if cols:
        for row in rows:
            names = set(row.keys())
            data = row["data"] if "data" in names else None
            if data is None:
                try:
                    data = (blob_dir / row["id"]).read_bytes()
                except OSError:
                    data = None
            if data is None:
                print(f"[SKIP] Blob {row['id']} has no data file; metadata was not imported.")
                continue
            target.execute("INSERT INTO blobs(id,owner,ctype,size,kind,created,data) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                           (row["id"], row["owner"], row["ctype"], row["size"], row["kind"], row["created"], data))
        copied["blobs"] = len(rows)

    source.close()
    print("Migration completed. Rows seen:")
    for table, count in copied.items():
        print(f"  {table}: {count}")
    print("Check /healthz and test login before switching your users to the new site.")
    print("IMPORTANT: LUNA_SECRET must match the old secret.key contents to preserve login compatibility.")


if __name__ == "__main__":
    main()
