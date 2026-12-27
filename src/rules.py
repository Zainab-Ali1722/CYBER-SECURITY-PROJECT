from datetime import timedelta
import uuid

# --- Configurable thresholds ---
R1_THRESHOLD = 5
R1_WINDOW_MINUTES = 10
R2_FAIL_THRESHOLD = 3
R2_WINDOW_MINUTES = 10
R3_KEYWORDS = ("privilege", "sudoers", "account_created", "account created", "group_add", "new admin account")
R5_THRESHOLD = 3
R5_WINDOW_MINUTES = 10

def _is_failed_login(ev):
    et = ev.get("event_type", "")
    msg = (ev.get("message") or "").lower()
    return et in ("LOGIN_FAILED", "FAILED_LOGIN", "AUTH_FAILURE") or "failed password" in msg or "invalid user" in msg

def _is_success_login(ev):
    et = ev.get("event_type", "")
    msg = (ev.get("message") or "").lower()
    return et in ("LOGIN_SUCCESS", "SUCCESSFUL_LOGIN") or "accepted password" in msg or "accepted publickey" in msg

def _is_privilege_change(ev):
    et = (ev.get("event_type") or "").upper()
    msg = (ev.get("message") or "").lower()
    if et in ("PRIVILEGE_CHANGE", "ACCOUNT_CREATED", "ADMIN_ADDED", "GROUP_ADD"):
        return True
    if _is_failed_login(ev):
        return False
    return any(k in msg for k in R3_KEYWORDS)

def _is_access_denied(ev):
    et = (ev.get("event_type") or "").upper()
    msg = (ev.get("message") or "").lower()
    return et in ("ACCESS_DENIED", "PERMISSION_DENIED") or "permission denied" in msg or "access denied" in msg

# --- R1: Repeated failed logins ---
def rule_r1_failed_logins(events):
    alerts = []
    by_key = {}
    for ev in events:
        if _is_failed_login(ev):
            key = (ev.get("username") or "unknown", ev.get("source_ip") or "unknown")
            by_key.setdefault(key, []).append(ev)

    for (username, ip), fails in by_key.items():
        fails.sort(key=lambda e: e["timestamp"])
        for i in range(len(fails)):
            window_start = fails[i]["timestamp"]
            window_end = window_start + timedelta(minutes=R1_WINDOW_MINUTES)
            count = sum(1 for f in fails[i:] if f["timestamp"] <= window_end)
            if count >= R1_THRESHOLD:
                alerts.append({
                    "alert_id": "R1-" + str(uuid.uuid4())[:8],
                    "timestamp": window_start.isoformat(),
                    "rule": "R1",
                    "severity": "Medium",
                    "entity": f"{username} ({ip})",
                    "evidence": [f["message"] for f in fails[i:i+count]],
                })
                break
    return alerts

# --- R2: Successful login after sequence of failures ---
def rule_r2_success_after_failures(events):
    alerts = []
    by_user = {}
    for ev in events:
        by_user.setdefault(ev.get("username") or "unknown", []).append(ev)

    for username, user_events in by_user.items():
        user_events.sort(key=lambda e: e["timestamp"])
        fails = [e for e in user_events if _is_failed_login(e)]
        successes = [e for e in user_events if _is_success_login(e)]
        for succ in successes:
            recent_fails = [
                f for f in fails
                if f["timestamp"] < succ["timestamp"]
                and (succ["timestamp"] - f["timestamp"]) <= timedelta(minutes=R2_WINDOW_MINUTES)
            ]
            if len(recent_fails) >= R2_FAIL_THRESHOLD:
                alerts.append({
                    "alert_id": "R2-" + str(uuid.uuid4())[:8],
                    "timestamp": succ["timestamp"].isoformat(),
                    "rule": "R2",
                    "severity": "High",
                    "entity": username,
                    "evidence": [f["message"] for f in recent_fails] + [succ["message"]],
                })
                break
    return alerts

# --- R3: Privileged account change / admin group addition ---
def rule_r3_privilege_change(events):
    alerts = []
    for ev in events:
        if _is_privilege_change(ev):
            alerts.append({
                "alert_id": "R3-" + str(uuid.uuid4())[:8],
                "timestamp": ev["timestamp"].isoformat(),
                "rule": "R3",
                "severity": "High",
                "entity": ev.get("username") or "unknown",
                "evidence": [ev.get("message", "")],
            })
    return alerts

# --- R5: Repeated access-denied events ---
def rule_r5_access_denied(events):
    alerts = []
    by_key = {}
    for ev in events:
        if _is_access_denied(ev):
            key = (ev.get("username") or "unknown", ev.get("source_ip") or "unknown")
            by_key.setdefault(key, []).append(ev)

    for (username, ip), denied in by_key.items():
        denied.sort(key=lambda e: e["timestamp"])
        for i in range(len(denied)):
            window_start = denied[i]["timestamp"]
            window_end = window_start + timedelta(minutes=R5_WINDOW_MINUTES)
            count = sum(1 for d in denied[i:] if d["timestamp"] <= window_end)
            if count >= R5_THRESHOLD:
                alerts.append({
                    "alert_id": "R5-" + str(uuid.uuid4())[:8],
                    "timestamp": window_start.isoformat(),
                    "rule": "R5",
                    "severity": "Low",
                    "entity": f"{username} ({ip})",
                    "evidence": [d["message"] for d in denied[i:i+count]],
                })
                break
    return alerts
