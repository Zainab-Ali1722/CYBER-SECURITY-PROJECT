import json, os, sys

# Run as if we are inside src/, so "../data/public_sample.csv" works
PROJECT_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
os.chdir(SRC_DIR)
sys.path.insert(0, SRC_DIR)

from parser import LogParser          # <-- change if class name differs
from normalizer import normalize_records
from rules import rule_r1_failed_logins, rule_r2_success_after_failures

# Now inside src/, so ../data points to project/data
p = LogParser("../data/public_sample.csv")
parsed = p.parse()

if isinstance(parsed, dict):
    raw_records = parsed.get("valid_events") or parsed.get("events") or parsed.get("records") or []
elif isinstance(parsed, list):
    raw_records = parsed
else:
    raw_records = []

events = normalize_records(raw_records)
print(f"Normalized events: {len(events)}")

alerts = []
alerts.extend(rule_r1_failed_logins(events))
alerts.extend(rule_r2_success_after_failures(events))

out_dir = os.path.join(PROJECT_ROOT, "output")
os.makedirs(out_dir, exist_ok=True)
out_path = os.path.join(out_dir, "alerts.json")
with open(out_path, "w") as f:
    json.dump(alerts, f, indent=2, default=str)

print(f"Total alerts: {len(alerts)}")
for a in alerts[:10]:
    print(f"  {a['rule']} | {a['severity']} | {a['entity']}")
print(f"Saved to {out_path}")