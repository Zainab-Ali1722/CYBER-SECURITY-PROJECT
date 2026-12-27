import csv
import os

# Default static blocklist — small set of known-bad IPs (example values)
DEFAULT_BLOCKLIST = {
    "198.2.75.28": "Known SSH brute-force source (example)",
    "203.0.113.5": "Known scanning source (example)",
    "192.0.2.10": "Known credential-stuffing source (example)",
}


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


def enrich_alerts(alerts, blocklist=None):
    """Add threat_intel field to each alert based on source_ip."""
    if blocklist is None:
        blocklist = load_blocklist()

    enriched = []
    for a in alerts:
        a = dict(a)  # shallow copy
        entity = a.get("entity", "")
        ip = ""
        # entity format: "username (ip)" or just "username"
        if "(" in entity and ")" in entity:
            ip = entity.split("(")[-1].rstrip(")").strip()
        else:
            # try to find an IP-like token in evidence
            for ev in a.get("evidence", []):
                for token in str(ev).split():
                    if token.count(".") == 3 and all(p.isdigit() for p in token.split(".")):
                        ip = token
                        break
                if ip:
                    break

        if ip and ip in blocklist:
            a["threat_intel"] = {
                "source_ip": ip,
                "known_bad": True,
                "reason": blocklist[ip],
                "source": "static_blocklist",
            }
            # Escalate severity if known-bad and not already High
            if a.get("severity") != "High":
                a["severity"] = "High"
        else:
            a["threat_intel"] = {
                "source_ip": ip,
                "known_bad": False,
                "reason": None,
                "source": "static_blocklist",
            }
        enriched.append(a)
    return enriched
