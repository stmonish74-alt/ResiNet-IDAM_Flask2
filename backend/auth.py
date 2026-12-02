
import os
import sqlite3
from pathlib import Path

# Vercel supports temporary writable storage in /tmp.
if os.environ.get("VERCEL"):
    DB_PATH = Path("/tmp/resinet_auth.db")
else:
    DB_PATH = Path(__file__).resolve().parent.parent / "resinet_auth.db"

DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def _connect():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def initialize_auth():
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)
        conn.commit()


def verify_admin(username, password):
    if not username or not password:
        return None

    with _connect() as conn:
        account = conn.execute(
            "SELECT * FROM admins WHERE username = ? AND password = ?",
            (username, password)
        ).fetchone()

    return account
