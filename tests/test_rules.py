import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from datetime import datetime, timedelta
from rules import (
    rule_r1_failed_logins,
    rule_r2_success_after_failures,
    rule_r3_privilege_change,
    rule_r5_access_denied,
)

def make_event(ts, event_type, username="ali", source_ip="192.168.1.50", message=None):
    return {
        "timestamp": ts,
        "source": "server1",
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": message if message is not None else f"{event_type} for {username}",
    }

def test_r1_positive():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base + timedelta(seconds=i*30), "LOGIN_FAILED") for i in range(5)]
    alerts = rule_r1_failed_logins(events)
    assert len(alerts) >= 1
    assert alerts[0]["rule"] == "R1"

def test_r1_negative():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base + timedelta(seconds=i*30), "LOGIN_FAILED") for i in range(3)]
    alerts = rule_r1_failed_logins(events)
    assert len(alerts) == 0

def test_r2_positive():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base + timedelta(seconds=i*30), "LOGIN_FAILED") for i in range(3)]
    events.append(make_event(base + timedelta(minutes=5), "LOGIN_SUCCESS"))
    alerts = rule_r2_success_after_failures(events)
    assert len(alerts) >= 1
    assert alerts[0]["rule"] == "R2"

def test_r2_negative():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base, "LOGIN_SUCCESS")]
    alerts = rule_r2_success_after_failures(events)
    assert len(alerts) == 0

def test_r3_positive():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base, "PRIVILEGE_CHANGE", username="admin2", message="New admin account created")]
    alerts = rule_r3_privilege_change(events)
    assert len(alerts) >= 1
    assert alerts[0]["rule"] == "R3"
    assert alerts[0]["severity"] == "High"

def test_r3_negative():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base, "LOGIN_SUCCESS", username="ali")]
    alerts = rule_r3_privilege_change(events)
    assert len(alerts) == 0

def test_r5_positive():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base + timedelta(seconds=i*30), "ACCESS_DENIED") for i in range(3)]
    alerts = rule_r5_access_denied(events)
    assert len(alerts) >= 1
    assert alerts[0]["rule"] == "R5"
    assert alerts[0]["severity"] == "Low"

def test_r5_negative():
    base = datetime(2026, 12, 1, 10, 0, 0)
    events = [make_event(base, "ACCESS_DENIED")]
    alerts = rule_r5_access_denied(events)
    assert len(alerts) == 0