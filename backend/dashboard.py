from datetime import datetime, timedelta


def get_dashboard_data():
    """Combine local prototype records with clearly labelled sample telemetry."""
    from backend.zero_trust import get_access_logs
    from backend.workspace import list_alerts

    logs = get_access_logs(limit=500)
    alerts = list_alerts()
    allowed = sum(1 for item in logs if item.get("decision") == "ALLOW")
    denied = sum(1 for item in logs if item.get("decision") == "DENY")
    active_alerts = sum(1 for item in alerts if item.get("status") != "Resolved")
    recent_risks = [int(item.get("risk_score", 0)) for item in logs]
    current_risk = round(sum(recent_risks) / len(recent_risks)) if recent_risks else 0

    return {
        "mode": "DEMO DATA",
        "network_events": len(get_recent_events()),
        "threats_detected": active_alerts,
        "access_allowed": allowed,
        "access_denied": denied,
        "risk_score": current_risk,
        "threat_distribution": [
            {"label": "Normal", "value": 72},
            {"label": "Suspicious", "value": 19},
            {"label": "Malicious", "value": 9}
        ],
        "traffic": [
            {"time": "00:00", "value": 18},
            {"time": "04:00", "value": 24},
            {"time": "08:00", "value": 38},
            {"time": "12:00", "value": 31},
            {"time": "16:00", "value": 55},
            {"time": "20:00", "value": 42},
            {"time": "23:00", "value": 48}
        ]
    }


def get_recent_events():
    now = datetime.now()
    rows = [
        ("Unusual outbound traffic", "Suspicious", "10.0.2.18", "Investigate"),
        ("Multiple failed login attempts", "High", "10.0.1.44", "Review"),
        ("Successful analyst sign-in", "Info", "10.0.0.12", "Allowed"),
        ("Unrecognized service request", "Medium", "10.0.3.27", "Monitor"),
        ("Policy check completed", "Info", "10.0.0.31", "Allowed"),
    ]
    return [
        {
            "time": (now - timedelta(minutes=i * 7)).strftime("%H:%M:%S"),
            "event": event,
            "severity": severity,
            "source": source,
            "action": action
        }
        for i, (event, severity, source, action) in enumerate(rows)
    ]
