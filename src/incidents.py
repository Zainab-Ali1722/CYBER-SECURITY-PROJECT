from datetime import timedelta
import uuid


def aggregate_incidents(alerts, window_minutes=30):
    """
    Group alerts by (entity, rule) within a time window into incidents.
    Returns a list of incident dicts.
    """
    if not alerts:
        return []

    # Parse timestamps and sort
    parsed = []
    for a in alerts:
        ts = a.get("timestamp")
        if isinstance(ts, str):
            from datetime import datetime
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                continue
        parsed.append((ts, a))
    parsed.sort(key=lambda x: x[0])

    # Group by (entity, rule)
    by_key = {}
    for ts, a in parsed:
        key = (a.get("entity", "unknown"), a.get("rule", "unknown"))
        by_key.setdefault(key, []).append((ts, a))

    incidents = []
    for (entity, rule), items in by_key.items():
        items.sort(key=lambda x: x[0])
        current = None
        for ts, a in items:
            if current is None:
                current = {
                    "incident_id": "INC-" + str(uuid.uuid4())[:8],
                    "rule": rule,
                    "entity": entity,
                    "severity": a.get("severity", "Low"),
                    "first_seen": ts,
                    "last_seen": ts,
                    "alert_count": 1,
                    "alert_ids": [a.get("alert_id", "")],
                    "evidence": list(a.get("evidence", [])),
                }
            else:
                if ts - current["last_seen"] <= timedelta(minutes=window_minutes):
                    current["last_seen"] = ts
                    current["alert_count"] += 1
                    current["alert_ids"].append(a.get("alert_id", ""))
                    current["evidence"].extend(a.get("evidence", []))
                    # Escalate severity if any alert in the incident is High
                    if a.get("severity") == "High":
                        current["severity"] = "High"
                else:
                    incidents.append(_finalize(current))
                    current = {
                        "incident_id": "INC-" + str(uuid.uuid4())[:8],
                        "rule": rule,
                        "entity": entity,
                        "severity": a.get("severity", "Low"),
                        "first_seen": ts,
                        "last_seen": ts,
                        "alert_count": 1,
                        "alert_ids": [a.get("alert_id", "")],
                        "evidence": list(a.get("evidence", [])),
                    }
        if current:
            incidents.append(_finalize(current))

    return incidents


def _finalize(inc):
    inc["first_seen"] = inc["first_seen"].isoformat() if hasattr(inc["first_seen"], "isoformat") else str(inc["first_seen"])
    inc["last_seen"] = inc["last_seen"].isoformat() if hasattr(inc["last_seen"], "isoformat") else str(inc["last_seen"])
    return inc


def save_incidents_json(incidents, out_path):
    import json, os
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(incidents, f, indent=2, default=str)
    return out_path
