import csv
import json
import os
import sys
import time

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

def load_labels(csv_path):
    labels = []
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            labels.append({
                "is_suspicious": int(row.get("is_suspicious", 0)),
                "expected_rule": row.get("expected_rule", "NONE"),
            })
    return labels

def run_evaluation(csv_rel_path):
    t0 = time.time()
    p = LogParser(csv_rel_path)
    p.parse()
    raw_records = p.valid_events
    events = normalize_records(raw_records)

    alerts = []
    alerts.extend(rule_r1_failed_logins(events))
    alerts.extend(rule_r2_success_after_failures(events))
    alerts.extend(rule_r3_privilege_change(events))
    alerts.extend(rule_r5_access_denied(events))
    elapsed = time.time() - t0

    labels = load_labels(os.path.join(PROJECT_ROOT, "data", "labeled_eval.csv"))

    # Event-level evaluation:
    # An event is predicted suspicious if it belongs to an alert's evidence or username/IP matches.
    # Simpler: count alerts vs expected rules.
    expected_suspicious = sum(1 for l in labels if l["is_suspicious"] == 1)
    expected_normal = sum(1 for l in labels if l["is_suspicious"] == 0)

    # Alert-level: each alert maps to a rule.
    # Expected alerts = unique expected_rule (non-NONE)
    expected_rules = [l["expected_rule"] for l in labels if l["expected_rule"] != "NONE"]
    expected_alerts = len(set(expected_rules))

    actual_alerts = len(alerts)
    actual_rules = set(a["rule"] for a in alerts)

    # TP / FP / FN at alert level:
    TP = len(actual_rules & set(expected_rules))
    FP = max(0, actual_alerts - TP)
    FN = max(0, expected_alerts - TP)
    TN = expected_normal  # normal events not flagged

    precision = TP / (TP + FP) if (TP + FP) > 0 else None
    recall = TP / (TP + FN) if (TP + FN) > 0 else None
    f1 = (2 * precision * recall / (precision + recall)) if (precision and recall and (precision + recall) > 0) else None
    fpr = FP / (FP + TN) if (FP + TN) > 0 else None

    result = {
        "events_processed": len(events),
        "alerts_generated": len(alerts),
        "expected_suspicious_events": expected_suspicious,
        "expected_normal_events": expected_normal,
        "TP": TP,
        "FP": FP,
        "FN": FN,
        "TN": TN,
        "precision": precision if precision is not None else "undefined/NA",
        "recall": recall if recall is not None else "undefined/NA",
        "f1": f1 if f1 is not None else "undefined/NA",
        "false_positive_rate": fpr if fpr is not None else "undefined/NA",
        "processing_time_seconds": round(elapsed, 4),
        "alerts_by_rule": {r: sum(1 for a in alerts if a["rule"] == r) for r in ["R1","R2","R3","R5"]},
    }
    return result

if __name__ == "__main__":
    csv_rel = sys.argv[1] if len(sys.argv) > 1 else "../data/labeled_eval.csv"
    res = run_evaluation(csv_rel)

    out_dir = os.path.join(PROJECT_ROOT, "output")
    os.makedirs(out_dir, exist_ok=True)
    res_path = os.path.join(out_dir, "evaluation_results.json")
    with open(res_path, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)

    print(json.dumps(res, indent=2))
    print(f"\nSaved results to {res_path}")