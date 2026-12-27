import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from datetime import datetime, timedelta
from incidents import aggregate_incidents
from enrich import enrich_alerts, load_blocklist
from metrics_extra import recall_at_budget


def make_alert(rule, entity, severity, ts, alert_id=None, evidence=None):
    return {
        "alert_id": alert_id or f"{rule}-{ts}",
        "timestamp": ts.isoformat(),
        "rule": rule,
        "severity": severity,
        "entity": entity,
        "evidence": evidence or [f"{rule} evidence"],
    }


# --- Incident aggregation ---
def test_incident_groups_same_entity_within_window():
    base = datetime(2026, 12, 1, 10, 0, 0)
    alerts = [
        make_alert("R1", "bob (1.1.1.1)", "Medium", base),
        make_alert("R1", "bob (1.1.1.1)", "Medium", base + timedelta(minutes=5)),
        make_alert("R1", "bob (1.1.1.1)", "Medium", base + timedelta(minutes=10)),
    ]
    incidents = aggregate_incidents(alerts, window_minutes=30)
    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == 3


def test_incident_splits_outside_window():
    base = datetime(2026, 12, 1, 10, 0, 0)
    alerts = [
        make_alert("R1", "bob (1.1.1.1)", "Medium", base),
        make_alert("R1", "bob (1.1.1.1)", "Medium", base + timedelta(hours=2)),
    ]
    incidents = aggregate_incidents(alerts, window_minutes=30)
    assert len(incidents) == 2


def test_incident_escalates_severity():
    base = datetime(2026, 12, 1, 10, 0, 0)
    alerts = [
        make_alert("R1", "bob (1.1.1.1)", "Medium", base),
        make_alert("R1", "bob (1.1.1.1)", "High", base + timedelta(minutes=1)),
    ]
    incidents = aggregate_incidents(alerts, window_minutes=30)
    assert incidents[0]["severity"] == "High"


# --- Threat intel enrichment ---
def test_enrich_marks_known_bad_ip():
    alerts = [make_alert("R1", "bob (198.2.75.28)", "Medium", datetime(2026, 12, 1, 10, 0, 0))]
    enriched = enrich_alerts(alerts, blocklist={"198.2.75.28": "known bad"})
    assert enriched[0]["threat_intel"]["known_bad"] is True
    assert enriched[0]["severity"] == "High"  # escalated


def test_enrich_marks_unknown_ip_clean():
    alerts = [make_alert("R1", "bob (10.0.0.1)", "Medium", datetime(2026, 12, 1, 10, 0, 0))]
    enriched = enrich_alerts(alerts, blocklist={})
    assert enriched[0]["threat_intel"]["known_bad"] is False
    assert enriched[0]["severity"] == "Medium"  # unchanged


# --- Recall@K ---
def test_recall_at_budget_full_when_top_alerts_cover_rules():
    alerts = [
        make_alert("R2", "ali", "High", datetime(2026, 12, 1, 10, 0, 0)),
        make_alert("R1", "bob", "Medium", datetime(2026, 12, 1, 10, 0, 0)),
    ]
    result = recall_at_budget(alerts, expected_rules=["R1", "R2"], budgets=(1, 2))
    assert result["top_1"] == 0.5   # only High (R2) in top 1
    assert result["top_2"] == 1.0   # both rules in top 2


def test_recall_at_budget_zero_when_empty():
    result = recall_at_budget([], expected_rules=["R1", "R2"], budgets=(1,))
    assert result["top_1"] == 0.0
