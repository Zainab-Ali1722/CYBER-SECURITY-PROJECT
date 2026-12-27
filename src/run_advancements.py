import json
import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC_DIR = os.path.join(PROJECT_ROOT, "src")
sys.path.insert(0, SRC_DIR)

from enrich import enrich_alerts, load_blocklist
from incidents import aggregate_incidents, save_incidents_json
from metrics_extra import recall_at_budget


def main():
    alerts_path = os.path.join(PROJECT_ROOT, "output", "alerts.json")
    if not os.path.exists(alerts_path):
        print(f"Error: {alerts_path} not found. Run run_pipeline.py first.")
        return

    with open(alerts_path, encoding="utf-8") as f:
        alerts = json.load(f)

    live = "--live" in sys.argv
    blocklist_path = os.path.join(PROJECT_ROOT, "data", "blocklist.csv")
    blocklist = load_blocklist(blocklist_path)

    print(f"Loaded {len(alerts)} alerts from {alerts_path}")
    print(f"Live lookup: {'enabled (AbuseIPDB)' if live and os.environ.get('ABUSEIPDB_API_KEY') else 'disabled (static blocklist)'}")

    enriched = enrich_alerts(alerts, blocklist=blocklist, live=live)
    incidents = aggregate_incidents(enriched, window_minutes=30)

    incidents_path = os.path.join(PROJECT_ROOT, "output", "incidents.json")
    save_incidents_json(incidents, incidents_path)

    # Save enriched alerts too
    enriched_path = os.path.join(PROJECT_ROOT, "output", "alerts_enriched.json")
    with open(enriched_path, "w", encoding="utf-8") as f:
        json.dump(enriched, f, indent=2, default=str)

    # Recall@K if evaluation results exist
    eval_path = os.path.join(PROJECT_ROOT, "output", "evaluation_results.json")
    if os.path.exists(eval_path):
        with open(eval_path, encoding="utf-8") as f:
            ev = json.load(f)
        expected = list(ev.get("alerts_by_rule", {}).keys())
        r_at_k = recall_at_budget(enriched, expected_rules=expected, budgets=(1, 3, 5, 10))
        print("Recall@K:", r_at_k)

    # Summary
    by_sev = {}
    for i in incidents:
        by_sev[i["severity"]] = by_sev.get(i["severity"], 0) + 1
    print(f"Incidents: {len(incidents)}")
    print("Incidents by severity:", by_sev)
    print(f"Saved: {incidents_path}")
    print(f"Saved: {enriched_path}")


if __name__ == "__main__":
    main()
