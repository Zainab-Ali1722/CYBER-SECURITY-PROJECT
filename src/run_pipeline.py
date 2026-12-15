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

# parse() fills p.valid_events and returns nothing
p = LogParser("../data/public_sample.csv")
p.parse()
raw_records = p.valid_events

events = normalize_records(raw_records)
print(f"Normalized events: {len(events)}")

alerts = []
alerts.extend(rule_r1_failed_logins(events))
alerts.extend(rule_r2_success_after_failures(events))
alerts.extend(rule_r3_privilege_change(events))
alerts.extend(rule_r5_access_denied(events))

out_dir = os.path.join(PROJECT_ROOT, "output")
os.makedirs(out_dir, exist_ok=True)
out_path = os.path.join(out_dir, "alerts.json")
with open(out_path, "w") as f:
    json.dump(alerts, f, indent=2, default=str)

print(f"Total alerts: {len(alerts)}")
for a in alerts[:15]:
    print(f"  {a['rule']} | {a['severity']} | {a['entity']}")
print(f"Saved to {out_path}")