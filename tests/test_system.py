import os
import sys
import time
import json
import pytest

PROJECT_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
if SRC_DIR not in sys.path:
    sys.path.insert(0, SRC_DIR)

from parser import LogParser
from normalizer import normalize_records
from rules import (
    rule_r1_failed_logins,
    rule_r2_success_after_failures,
    rule_r3_privilege_change,
    rule_r5_access_denied,
)
from run_pipeline import run_analysis

def _load_events(csv_rel):
    # parser expects path relative to src, so pass "../data/..."
    p = LogParser(os.path.join("..", csv_rel))
    p.parse()
    return normalize_records(p.valid_events), p

# ---- 1. POSITIVE TESTS ----
def test_positive_r1():
    events, _ = _load_events("data/synthetic_demo.csv")
    alerts = rule_r1_failed_logins(events)
    assert any(a["rule"] == "R1" for a in alerts)

def test_positive_r2():
    events, _ = _load_events("data/synthetic_demo.csv")
    alerts = rule_r2_success_after_failures(events)
    assert any(a["rule"] == "R2" for a in alerts)

def test_positive_r3():
    events, _ = _load_events("data/synthetic_demo.csv")
    alerts = rule_r3_privilege_change(events)
    assert any(a["rule"] == "R3" for a in alerts)

def test_positive_r5():
    events, _ = _load_events("data/synthetic_demo.csv")
    alerts = rule_r5_access_denied(events)
    assert any(a["rule"] == "R5" for a in alerts)

# ---- 2. NEGATIVE TESTS ----
def test_negative_normal_activity():
    events, _ = _load_events("data/public_sample.csv")
    # public sample has mostly UNKNOWN/connection lines; ensure R5 doesn't falsely fire
    alerts = rule_r5_access_denied(events)
    assert len(alerts) == 0

# ---- 3. BOUNDARY TESTS ----
def test_boundary_r1():
    events, _ = _load_events("data/boundary_test.csv")
    alerts = rule_r1_failed_logins(events)
    # u4=4 fails (no), u5=5 fails (yes), u6=6 fails (yes)
    entities = [a["entity"] for a in alerts]
    assert not any("u4" in e for e in entities)
    assert any("u5" in e for e in entities)
    assert any("u6" in e for e in entities)

# ---- 4. MALFORMED INPUT ----
def test_malformed_input():
    events, parser = _load_events("data/malformed_test.csv")
    summary = parser.get_summary()
    # 4 valid rows, 3 malformed rows
    assert summary["total_valid"] == 4
    assert summary["total_malformed"] == 3

# ---- 5. INTEGRATION TEST ----
def test_integration_full_pipeline():
    from run_pipeline import run_analysis, save_and_report

    events, alerts, summary = run_analysis("../data/synthetic_demo.csv")
    save_and_report(events, alerts, summary)   # <-- writes output/alerts.json + alerts.db

    assert summary["events_processed"] == 13
    assert summary["alerts_generated"] == 4
    assert summary["alerts_by_rule"] == {"R1": 1, "R2": 1, "R3": 1, "R5": 1}

    json_path = os.path.join(PROJECT_ROOT, "output", "alerts.json")
    assert os.path.exists(json_path)
    with open(json_path, encoding="utf-8") as f:
        data = json.load(f)
    assert len(data) == 4
    for a in data:
        for field in ("alert_id", "timestamp", "rule", "severity", "entity", "evidence"):
            assert field in a
# ---- 6. PERFORMANCE TEST ----
def test_performance_public_sample():
    t0 = time.time()
    events, alerts, summary = run_analysis("../data/public_sample.csv")
    elapsed = time.time() - t0
    assert summary["events_processed"] > 0
    # must process 804 events in under 5 seconds on this machine
    assert elapsed < 5.0, f"Too slow: {elapsed:.2f}s"

# ---- 7. REPEATABILITY TEST ----
def test_repeatability():
    events1, alerts1, summary1 = run_analysis("../data/synthetic_demo.csv")
    events2, alerts2, summary2 = run_analysis("../data/synthetic_demo.csv")
    assert len(events1) == len(events2)
    assert len(alerts1) == len(alerts2)
    assert summary1["alerts_by_rule"] == summary2["alerts_by_rule"]
    # same rule + severity + entity sequence
    sig1 = [(a["rule"], a["severity"], a["entity"]) for a in alerts1]
    sig2 = [(a["rule"], a["severity"], a["entity"]) for a in alerts2]
    assert sig1 == sig2