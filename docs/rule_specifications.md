# Detection Rule Specifications

To detect suspicious activity, the system implements four transparent, rule-based detections. Thresholds and time windows are configurable as module-level constants in `src/rules.py` and are documented here as the default values used in testing.

| Rule ID | Rule Name | Detection Logic | Default Threshold / Window | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **R1** | Repeated Failed Logins | Triggers when a single username and source IP generate multiple `LOGIN_FAILED` events. | 5 failures within 10 minutes (`R1_THRESHOLD = 5`, `R1_WINDOW_MINUTES = 10`). | Medium |
| **R2** | Successful Login After Failures | Triggers when a `LOGIN_SUCCESS` occurs for the same username that previously generated multiple `LOGIN_FAILED` events. | 3 failures followed by a success within 10 minutes (`R2_FAIL_THRESHOLD = 3`, `R2_WINDOW_MINUTES = 10`). | High |
| **R3** | Privileged Account Change | Triggers on `PRIVILEGE_CHANGE`, `ACCOUNT_CREATED`, `ADMIN_ADDED`, or `GROUP_ADD` events, or messages containing privilege/admin keywords. | Any single occurrence. | High |
| **R5** | Repeated Access Denied | Triggers when multiple `ACCESS_DENIED` events occur for the same username and source IP in a short period. | 3 access denials within 10 minutes (`R5_THRESHOLD = 3`, `R5_WINDOW_MINUTES = 10`). | Low |

## Design Justification
*   **Why these rules?** They represent common attack patterns (brute force, credential stuffing, privilege escalation, and unauthorized access attempts) that are detectable from authentication logs.
*   **Why these thresholds?** The 5-failures-in-10-minutes threshold (R1) is a conservative baseline that minimizes false positives from normal user typos while still catching sustained brute-force attempts.
*   **Why 10-minute windows?** The public Security-Gym dataset contains attack bursts that span several minutes; a 10-minute window captures these without producing excessive alerts on normal activity.
*   **Evidence-based:** Every alert includes the specific log lines that triggered it, allowing an analyst to review context before acting.

## Implementation Reference
- File: `src/rules.py`
- Functions: `rule_r1_failed_logins`, `rule_r2_success_after_failures`, `rule_r3_privilege_change`, `rule_r5_access_denied`
- Tests: `tests/test_rules.py` (positive + negative for each rule), `tests/test_system.py` (integration, boundary, malformed, performance, repeatability)
