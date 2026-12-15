import json, os, sys

PROJECT_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
os.chdir(SRC_DIR)
sys.path.insert(0, SRC_DIR)

from parser import LogParser
from normalizer import normalize_records
from rules import (
    rule_r1_failed_logins,
    rule_r2_success_after_failures,
    rule_r3_privilege_change,
    rule_r5_access_denied,
)
from storage import save_alerts_json, save_alerts_sqlite

def run_analysis(csv_path="../data/public_sample.csv"):
    p = LogParser(csv_path)
    p.parse()
    raw_records = p.valid_events          # parser stores results here, not in return value

    events = normalize_records(raw_records)

    alerts = []
    alerts.extend(rule_r1_failed_logins(events))
    alerts.extend(rule_r2_success_after_failures(events))
    alerts.extend(rule_r3_privilege_change(events))
    alerts.extend(rule_r5_access_denied(events))

    by_rule = {}
    by_severity = {}
    for a in alerts:
        by_rule[a["rule"]] = by_rule.get(a["rule"], 0) + 1
        by_severity[a["severity"]] = by_severity.get(a["severity"], 0) + 1

    summary = {
        "events_processed": len(events),
        "events_malformed": p.get_summary().get("total_malformed", 0),
        "alerts_generated": len(alerts),
        "alerts_by_rule": by_rule,
        "alerts_by_severity": by_severity,
    }
    return events, alerts, summary

def save_and_report(events, alerts, summary):
    out_dir = os.path.join(PROJECT_ROOT, "output")
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "alerts.json")
    db_path = os.path.join(out_dir, "alerts.db")
    save_alerts_json(alerts, json_path)
    save_alerts_sqlite(alerts, db_path)

    print(f"Normalized events: {summary['events_processed']}")
    print(f"Total alerts: {summary['alerts_generated']}")
    print("Alerts by rule:", summary["alerts_by_rule"])
    print("Alerts by severity:", summary["alerts_by_severity"])
    print(f"Saved JSON: {json_path}")
    print(f"Saved SQLite: {db_path}")

if __name__ == "__main__":
    input_csv = sys.argv[1] if len(sys.argv) > 1 else "../data/public_sample.csv"
    if not os.path.isabs(input_csv) and not input_csv.startswith("../") and not input_csv.startswith("data/"):
        input_csv = "../data/" + input_csv
    elif input_csv.startswith("data/") or input_csv.startswith("data\\"):
        input_csv = "../" + input_csv.replace("\\", "/")

    events, alerts, summary = run_analysis(input_csv)
    save_and_report(events, alerts, summary)