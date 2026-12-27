import csv
import os
import json

# Default static blocklist — fallback when no API key or API fails
DEFAULT_BLOCKLIST = {
    "198.2.75.28": "Known SSH brute-force source (example)",
    "203.0.113.5": "Known scanning source (example)",
    "192.0.2.10": "Known credential-stuffing source (example)",
}

# AbuseIPDB threshold: 25+ = alert/triage (per AbuseIPDB docs)
ABUSEIPDB_THRESHOLD = 25


def load_blocklist(path=None):
    """Load a CSV blocklist (ip, reason) or fall back to defaults."""
    blocklist = dict(DEFAULT_BLOCKLIST)
    if path and os.path.exists(path):
        try:
            with open(path, newline="", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ip = (row.get("ip") or "").strip()
                    reason = (row.get("reason") or "listed").strip()
                    if ip:
                        blocklist[ip] = reason
        except Exception:
            pass
    return blocklist


def _lookup_abuseipdb(ip, api_key):
    """Query AbuseIPDB for a single IP. Returns dict or None on failure."""
    try:
        import urllib.request
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
        req = urllib.request.Request(url, headers={
            "Key": api_key,
            "Accept": "application/json",
        })
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        d = data.get("data", {})
        score = d.get("abuseConfidenceScore", 0)
        return {
            "source_ip": ip,
            "known_bad": score >= ABUSEIPDB_THRESHOLD,
            "confidence_score": score,
            "country": d.get("countryCode"),
            "isp": d.get("isp"),
            "total_reports": d.get("totalReports", 0),
            "last_reported": d.get("lastReportedAt"),
            "source": "abuseipdb",
        }
    except Exception:
        return None


def enrich_alerts(alerts, blocklist=None, live=False):
    """
    Add threat_intel field to each alert.
    If live=True and ABUSEIPDB_API_KEY is set, query AbuseIPDB;
    otherwise fall back to static blocklist.
    """
    if blocklist is None:
        blocklist = load_blocklist()

    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    use_live = live and bool(api_key)

    # Cache lookups so we don't hit the API twice for the same IP
    cache = {}

    enriched = []
    for a in alerts:
        a = dict(a)
        entity = a.get("entity", "")
        ip = _extract_ip(entity, a.get("evidence", []))

        if ip and ip in cache:
            intel = cache[ip]
        elif use_live and ip:
            intel = _lookup_abuseipdb(ip, api_key)
            if intel is None:
                # API failed — fall back to static
                intel = _static_intel(ip, blocklist)
            cache[ip] = intel
        else:
            intel = _static_intel(ip, blocklist)
            if ip:
                cache[ip] = intel

        a["threat_intel"] = intel

        # Escalate severity if known-bad and not already High
        if intel.get("known_bad") and a.get("severity") != "High":
            a["severity"] = "High"

        enriched.append(a)
    return enriched


def _extract_ip(entity, evidence):
    """Pull an IP from 'username (ip)' or from evidence text."""
    if "(" in entity and ")" in entity:
        return entity.split("(")[-1].rstrip(")").strip()
    for ev in evidence:
        for token in str(ev).split():
            parts = token.split(".")
            if len(parts) == 4 and all(p.isdigit() for p in parts):
                return token
    return ""


def _static_intel(ip, blocklist):
    if ip and ip in blocklist:
        return {
            "source_ip": ip,
            "known_bad": True,
            "reason": blocklist[ip],
            "source": "static_blocklist",
        }
    return {
        "source_ip": ip,
        "known_bad": False,
        "reason": None,
        "source": "static_blocklist",
    }
