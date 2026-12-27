def recall_at_budget(alerts, expected_rules, budgets=(1, 3, 5, 10)):
    """
    Compute Recall@K: if an analyst reviews only the top K alerts
    (sorted by severity High > Medium > Low), how many expected rules
    are covered?
    """
    sev_rank = {"High": 0, "Medium": 1, "Low": 2}
    ranked = sorted(alerts, key=lambda a: sev_rank.get(a.get("severity", "Low"), 3))

    results = {}
    for k in budgets:
        top_k = ranked[:k]
        rules_seen = set(a.get("rule") for a in top_k)
        covered = len(rules_seen & set(expected_rules))
        results[f"top_{k}"] = round(covered / len(expected_rules), 4) if expected_rules else 0.0
    return results
