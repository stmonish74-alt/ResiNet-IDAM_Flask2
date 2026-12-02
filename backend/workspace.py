"""SQLite-backed demo identity directory and alert workflow for ResiNet-IDAM."""
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "datasets" / "resinet_workspace.db"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

ROLES = {"administrator", "security_analyst", "viewer"}
ALERT_STATES = {"Open", "Investigating", "Resolved"}


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_workspace():
    with _connect() as conn:
        conn.execute("""
          CREATE TABLE IF NOT EXISTS identities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            role TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Active',
            created_at TEXT NOT NULL
          )
        """)
        conn.execute("""
          CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            source TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Open',
            notes TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
          )
        """)
        count = conn.execute("SELECT COUNT(*) FROM identities").fetchone()[0]
        if count == 0:
            now = datetime.now(timezone.utc).isoformat()
            conn.executemany(
                "INSERT INTO identities(full_name,email,role,status,created_at) VALUES(?,?,?,?,?)",
                [
                    ("ResiNet Administrator", "admin@resinet.local", "administrator", "Active", now),
                    ("Demo Security Analyst", "analyst@resinet.local", "security_analyst", "Active", now),
                    ("Demo Viewer", "viewer@resinet.local", "viewer", "Active", now),
                ],
            )
        alert_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        if alert_count == 0:
            now = datetime.now(timezone.utc).isoformat()
            conn.executemany(
                """INSERT INTO alerts(title,severity,source,description,status,notes,created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                [
                    ("Unusual outbound traffic", "Medium", "10.0.2.18", "Review the unusual outbound traffic pattern in the sample event feed.", "Open", "", now),
                    ("Multiple failed login attempts", "High", "10.0.1.44", "Investigate repeated failed authentication attempts in the sample event feed.", "Investigating", "Demo alert: analyst review in progress.", now),
                    ("Unrecognized service request", "Medium", "10.0.3.27", "Review the unrecognized service request and confirm whether it is expected.", "Open", "", now),
                ],
            )


def list_identities():
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM identities ORDER BY id ASC").fetchall()
    return [dict(row) for row in rows]


def create_identity(payload):
    name = str(payload.get("full_name", "")).strip()
    email = str(payload.get("email", "")).strip().lower()
    role = str(payload.get("role", "")).strip().lower()
    if not name or len(name) > 80:
        raise ValueError("Enter a name (maximum 80 characters).")
    if not email or len(email) > 160 or "@" not in email or "." not in email.split("@")[-1]:
        raise ValueError("Enter a valid email address.")
    if role not in ROLES:
        raise ValueError("Choose a valid role.")
    now = datetime.now(timezone.utc).isoformat()
    try:
        with _connect() as conn:
            cur = conn.execute(
                "INSERT INTO identities(full_name,email,role,status,created_at) VALUES(?,?,?,?,?)",
                (name, email, role, "Active", now),
            )
            new_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise ValueError("An identity with this email already exists.")
    return next(item for item in list_identities() if item["id"] == new_id)


def set_identity_status(identity_id, status):
    if status not in {"Active", "Suspended"}:
        raise ValueError("Status must be Active or Suspended.")
    with _connect() as conn:
        cur = conn.execute("UPDATE identities SET status=? WHERE id=?", (status, identity_id))
        if cur.rowcount == 0:
            raise ValueError("Identity not found.")
    return next(item for item in list_identities() if item["id"] == identity_id)


def delete_identity(identity_id):
    with _connect() as conn:
        cur = conn.execute("DELETE FROM identities WHERE id=?", (identity_id,))
        if cur.rowcount == 0:
            raise ValueError("Identity not found.")
    return True


def list_alerts():
    with _connect() as conn:
        rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]


def update_alert(alert_id, payload):
    status = str(payload.get("status", "")).strip()
    notes = str(payload.get("notes", "")).strip()
    if status not in ALERT_STATES:
        raise ValueError("Choose Open, Investigating or Resolved.")
    if len(notes) > 500:
        raise ValueError("Response notes must be 500 characters or fewer.")
    with _connect() as conn:
        cur = conn.execute("UPDATE alerts SET status=?, notes=? WHERE id=?", (status, notes, alert_id))
        if cur.rowcount == 0:
            raise ValueError("Alert not found.")
    with _connect() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    return dict(row)
