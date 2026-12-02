# ResiNet-IDAM — IT Security Demonstration Prototype

ResiNet-IDAM is an academic prototype based on the research direction:

**An Adaptive Deep Learning and Zero-Trust Framework for Detecting Zero-Day Intrusions in IT/OT Hybrid Critical Infrastructures.**

## Current demonstration scope

This release is intentionally scoped to **IT network-security data**. It does not connect to live production networks or OT/ICS equipment.

### Working modules in this Flask prototype

1. **Security Dashboard** — dashboard metrics and a sample security-event feed. Metrics/sample events are illustrative demo data, not live network telemetry.
2. **AI Intrusion Detection** — trains a supervised Random Forest classifier from a labelled CSV with a `Label` or `label` column, reports held-out Accuracy, Precision, Recall, F1 and a confusion matrix, and supports inference when the submitted record contains the complete trained feature schema. For very large datasets, the local demo caps each class at 20,000 records (retaining rare classes) to keep training responsive; the API reports the source and sampled row counts.
3. **IT Dataset Explorer** — uploads a CSV to Flask, reports row/column/missing/duplicate counts, cleans missing values and duplicates, saves `datasets/processed_dataset.csv`, and returns a preview.
4. **Identity & Access** — presents the proposed Administrator, Security Analyst and Viewer role model. Full account provisioning/authentication is not implemented in this demo.
5. **Zero-Trust Security** — evaluates username, role, requested resource, device trust, MFA status and risk score. Each ALLOW/DENY decision is stored in SQLite.
6. **Adaptive Monitoring** — displays the current sample event feed. Live packet capture, endpoint telemetry and an adaptive baseline are future work.
7. **Reports & Audit Logs** — displays persistent Zero-Trust decisions and supports CSV exports.

### Updated interface

- Warm ivory, sage/forest green and coral colour palette (no blue/black theme).
- Removed the “IT ENVIRONMENT” label and the “RA” initials.
- The bell opens a notification centre populated from the event feed and saved Zero-Trust audit records. Read/unread state is stored in the current browser.
- The ResiNet Admin profile opens a workspace menu with navigation shortcuts. It is a demonstration profile, not a login/account system.

## Run on Windows

1. Extract this ZIP.
2. Open the `ResiNet_IDAM_Updated` folder in VS Code.
3. Open a terminal in that folder.
4. Create and activate a virtual environment:

   ```powershell
   py -m venv venv
   .\venv\Scripts\Activate.ps1
   ```

5. Install dependencies:

   ```powershell
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   ```

6. Start Flask:

   ```powershell
   python app.py
   ```

7. Open `http://127.0.0.1:5000`.

If PowerShell blocks activation, use:

```powershell
venv\Scripts\python.exe -m pip install -r requirements.txt
venv\Scripts\python.exe app.py
```

## Recommended mentor demonstration sequence

1. Open the Security Dashboard and explain which numbers are sample demonstration values.
2. Open IT Dataset Explorer and upload a labelled IT network-flow CSV.
3. Explain preprocessing: duplicate removal, missing-value handling and feature inspection.
4. Open AI Intrusion Detection and train the Random Forest baseline. Explain the held-out test metrics and confusion matrix.
5. Use a prediction record only when it contains every feature expected by the trained model. The six-field sample form is not guaranteed to match a 78-feature dataset.
6. Open Zero-Trust Security. First submit a trusted device + verified MFA + low-risk request (expected ALLOW). Then submit an untrusted device or unverified MFA or risk score >= 70 (expected DENY).
7. Open Notifications and show that the decisions and event-feed entries appear there.
8. Open Reports & Audit Logs and export the persistent Zero-Trust records as CSV.
9. Click the ResiNet Admin profile to show the administrator workspace shortcuts.

## Research alignment and important limitations

The current ZIP contains a **Random Forest supervised classifier**, not a deep-learning model. It does not yet implement a validated zero-day detector, Isolation Forest anomaly detection, MLP/deep-learning inference, live network packet capture, production identity-provider integration, real MFA, or automatic adaptive policy updates. The dashboard's event stream and headline metrics are sample data. Do not present them as live SOC telemetry.

### Recommended next development stages

- **Stage A — Research-aligned detection:** add an MLP neural-network classifier and an Isolation Forest anomaly detector alongside the Random Forest baseline; evaluate with an unseen-attack test split and report false-positive rate, detection rate and per-class metrics.
- **Stage B — Real event pipeline:** ingest authorized PCAP/NetFlow/endpoint telemetry or a controlled replay feed; make dashboard metrics and alerts derive from ingested events.
- **Stage C — Adaptive response:** define explainable risk thresholds and controlled policy updates; require analyst approval for consequential actions.
- **Stage D — Identity management:** implement secure user accounts, role-based permissions, password hashing, session protection and a real MFA integration.
- **Stage E — Production architecture:** centralize audit storage, add monitoring/retention, deployment hardening and security testing.
- **Stage F — IT/OT expansion:** only after the IT prototype is validated, design a safe passive OT/ICS telemetry integration and test it in a controlled lab.

This is a research/demo prototype, not a production security control. Never upload confidential network logs or expose the development server to the public internet.

## Administrator sign-in

The website now opens with an administrator login page. The first startup creates a local administrator account if the `admin_users` table is empty.

**Default local demonstration credentials**
- Username: `admin`
- Password: `ResiNet@2026!`

Change these before first startup by setting the environment variables `RESINET_ADMIN_USERNAME` and `RESINET_ADMIN_PASSWORD`. Also set a long random `RESINET_SECRET_KEY`. On Windows PowerShell, for example:

```powershell
$env:RESINET_ADMIN_USERNAME = "admin"
$env:RESINET_ADMIN_PASSWORD = "Use-A-Strong-Unique-Password"
$env:RESINET_SECRET_KEY = "replace-with-a-long-random-secret"
python app.py
```

The first account is seeded only when no administrator account exists. Changing the environment variables after the account has already been created does not reset its password. Administrator credentials are stored as a Werkzeug password hash in `datasets/resinet_workspace.db`; the raw password is not stored. The dashboard and its API routes require an authenticated session. Sign out using the ResiNet Admin menu. Sessions expire after eight hours.

**Security scope:** This is an academic/local demonstration login, not a production identity provider. Before public deployment, add HTTPS, CSRF protection, login rate limiting, password reset/rotation, MFA, secure secret management and a formal account recovery process.


## Built-in demo data

Open **IT Dataset Explorer** and click **Load Demo Data** to copy the bundled sample CSV into the training pipeline.
