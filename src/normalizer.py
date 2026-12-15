from datetime import datetime

def normalize_record(raw: dict):
    if not isinstance(raw, dict):
        return None

    # Get timestamp (handle ISO format like 2012-12-30T06:26:07-05:00)
    ts_str = raw.get("timestamp")
    if not ts_str:
        return None
    try:
        # Python 3.11+ fromisoformat handles -05:00 natively; fallback for older Python
        ts = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
    except ValueError:
        try:
            ts = datetime.strptime(str(ts_str), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None

    return {
        "timestamp": ts,
        "source": raw.get("source", ""),
        "event_type": str(raw.get("event_type", "UNKNOWN")).upper().strip(),
        "username": raw.get("username", "unknown"),
        "source_ip": raw.get("source_ip", ""),
        "message": raw.get("message", ""),
    }

def normalize_records(raw_records):
    if isinstance(raw_records, dict):
        # In case her parser returns a dict of lists
        raw_records = raw_records.get("valid_events", [])
    events = []
    for r in raw_records:
        ev = normalize_record(r)
        if ev is not None:
            events.append(ev)
    return events