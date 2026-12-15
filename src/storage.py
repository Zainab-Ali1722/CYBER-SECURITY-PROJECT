import json
import os
import sqlite3

def save_alerts_json(alerts, out_path):
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(alerts, f, indent=2, default=str)
    return out_path

def save_alerts_sqlite(alerts, db_path):
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            timestamp TEXT,
            rule TEXT,
            severity TEXT,
            entity TEXT,
            evidence TEXT
        )
    """)
    cur.execute("DELETE FROM alerts")
    for a in alerts:
        cur.execute(
            "INSERT OR REPLACE INTO alerts (alert_id, timestamp, rule, severity, entity, evidence) VALUES (?, ?, ?, ?, ?, ?)",
            (
                str(a.get("alert_id", "")),
                str(a.get("timestamp", "")),
                str(a.get("rule", "")),
                str(a.get("severity", "")),
                str(a.get("entity", "")),
                json.dumps(a.get("evidence", [])),
            ),
        )
    conn.commit()
    conn.close()
    return db_path