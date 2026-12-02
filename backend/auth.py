"""Local administrator authentication for the ResiNet-IDAM demonstration."""
import os
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "datasets" / "resinet_workspace.db"


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_auth():
    """Create the admin table and seed one configurable local demo account."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        exists = conn.execute("SELECT id FROM admin_users LIMIT 1").fetchone()
        if not exists:
            username = os.environ.get("RESINET_ADMIN_USERNAME", "admin").strip() or "admin"
            password = os.environ.get("RESINET_ADMIN_PASSWORD", "ResiNet@2026!")
            conn.execute(
                "INSERT INTO admin_users(username,password_hash,created_at) VALUES(?,?,?)",
                (username, generate_password_hash(password), datetime.now(timezone.utc).isoformat())
            )


def verify_admin(username, password):
    with _connect() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash FROM admin_users WHERE username=? COLLATE NOCASE",
            (str(username or "").strip(),)
        ).fetchone()
    if row and check_password_hash(row["password_hash"], str(password or "")):
        return {"id": row["id"], "username": row["username"]}
    return None
