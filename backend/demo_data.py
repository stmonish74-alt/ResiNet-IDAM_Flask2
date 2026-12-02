"""Load bundled, clearly labelled sample data for local ResiNet-IDAM demos."""
import csv
import io
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BASE_DIR / "datasets"
SAMPLE_DATASET = DATASET_DIR / "sample_it_dataset.csv"
PROCESSED_DATASET = DATASET_DIR / "processed_dataset.csv"
AUDIT_DATABASE = DATASET_DIR / "zero_trust_audit.db"


def _seed_demo_access_logs():
    """Seed illustrative ALLOW/DENY audit rows once; never overwrite real logs."""
    with sqlite3.connect(AUDIT_DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                resource TEXT NOT NULL,
                device_trusted INTEGER NOT NULL,
                mfa_verified INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)
        count = conn.execute("SELECT COUNT(*) FROM access_logs").fetchone()[0]
        if count:
            return 0

        now = datetime.now(timezone.utc)
        samples = [
            ("analyst.demo", "security_analyst", "Threat analytics", 1, 1, 12, "ALLOW", "All Zero-Trust security checks passed", (now).isoformat()),
            ("admin.demo", "administrator", "Policy administration", 1, 1, 8, "ALLOW", "All Zero-Trust security checks passed", (now).isoformat()),
            ("guest.demo", "viewer", "Dataset repository", 1, 1, 82, "DENY", "Role is not authorized for this resource; High risk score", (now).isoformat()),
            ("unknown.device", "security_analyst", "Threat analytics", 0, 1, 74, "DENY", "Untrusted device; High risk score", (now).isoformat()),
        ]
        conn.executemany("""
            INSERT INTO access_logs (
                username, role, resource, device_trusted, mfa_verified,
                risk_score, decision, reason, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, samples)
        return len(samples)


def load_demo_data():
    """Copy the bundled labelled IT CSV into the training pipeline and seed audit examples."""
    if not SAMPLE_DATASET.is_file():
        raise FileNotFoundError("Bundled demo dataset is missing: datasets/sample_it_dataset.csv")

    DATASET_DIR.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(SAMPLE_DATASET, PROCESSED_DATASET)

    raw_csv = SAMPLE_DATASET.read_text(encoding="utf-8-sig")
    reader = csv.DictReader(io.StringIO(raw_csv.lstrip("\r\n\t ")))
    columns = [str(column).strip() for column in (reader.fieldnames or [])]
    rows = list(reader)

    if not rows or "label" not in [str(c).strip().lower() for c in columns]:
        raise ValueError("The bundled demo CSV must contain data rows and a label column.")

    seeded_logs = _seed_demo_access_logs()
    return {
        "status": "success",
        "message": "Demo IT dataset loaded successfully. Sample Zero-Trust audit events are ready.",
        "filename": SAMPLE_DATASET.name,
        "total_rows": len(rows),
        "total_columns": len(columns),
        "missing_values": sum(1 for row in rows for value in row.values() if value in (None, "")),
        "duplicate_rows": len(rows) - len({tuple(row.get(c, "") for c in columns) for row in rows}),
        "processed_rows": len(rows),
        "columns": columns,
        "preview": rows[:10],
        "seeded_audit_records": seeded_logs,
    }
