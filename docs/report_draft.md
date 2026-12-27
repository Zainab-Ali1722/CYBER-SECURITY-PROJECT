# Security Log Analyzer and Automated Alert System — Final Report (Week 11)

## Abstract
This report presents the design, implementation, testing, and evaluation of a Python-based security log analyzer. The tool parses CSV logs, normalizes events, applies four rule-based detection rules (R1, R2, R3, R5), and generates evidence-backed alerts saved to JSON and SQLite. Evaluation on a small hand-crafted labeled set (16 events) achieved precision, recall, and F1 of 1.0 with a 0.0 false-positive rate; this demonstrates functional correctness of the rules on clear patterns, not statistical validation, and false-positive behavior was observed on the broader public sample (see Chapter 6.4). All 19 tests passed. The prototype is intended for educational use and is not a production SIEM.

## Table of Contents
1. Introduction
2. Literature Review
3. Requirements and Methodology
4. System Design
5. Implementation
6. Testing and Results
7. Discussion and Future Work
8. Conclusion
References
Appendices

## List of Figures
- Figure 1: Pipeline architecture (Chapter 4)
- Figure 2: Confusion matrix (Chapter 6)

## List of Tables
- Table 1: Detection rules (Chapter 4)
- Table 2: Test categories (Chapter 6)
- Table 3: Evaluation metrics (Chapter 6)

---

## Chapter 1: Introduction

### 1.1 Background
Operating systems, servers, and network applications generate logs that record events such as successful logins, failed authentication attempts, and access denials. Security analysts rely on these logs to identify suspicious behavior. However, raw logs are often massive and inconsistent, making manual review time-consuming and prone to human error. An automated log analyzer normalizes these events and applies detection rules to generate prioritized alerts.

### 1.2 Problem Statement
Manual review of security logs is inefficient and can cause suspicious patterns—such as repeated failed logins followed by a success—to be overlooked. Different log formats further complicate the application of consistent detection logic. This project addresses the problem by developing a Python-based tool that ingests public or synthetic logs, normalizes records, detects defined suspicious patterns, and generates traceable alerts with supporting evidence.

### 1.3 Aim and Objectives
**Aim:** To design, implement, and evaluate a Python-based security log analyzer that detects selected suspicious events and generates useful, evidence-backed alerts.

**Objectives:**
1. Prepare a labeled public dataset of Linux authentication logs.
2. Develop a parser that validates records and handles malformed lines safely.
3. Implement at least four transparent detection rules (R1, R2, R3, R5).
4. Generate alerts with severity, timestamps, and supporting evidence.
5. Store processed events and alerts in a persistent database.
6. Evaluate the system using precision, recall, and false-positive rates.

### 1.4 Scope
**In Scope:** Ingesting CSV log files, normalizing fields, applying four rule-based detections, generating alerts, and saving outputs to storage.

**Out of Scope:** Real-time network monitoring, automated blocking actions, and the use of real confidential data.

### 1.5 Ethical Considerations
The project uses only public datasets (Security-Gym) and synthetic logs. No unauthorized systems were accessed, and no real personal data (PII) is included. The tool is designed strictly for educational detection and does not perform disruptive actions like disabling accounts.

---

## Chapter 2: Literature Review

### 2.1 The Role of Logs in Security Monitoring
NIST SP 800-92 (Kent & Souppaya, 2006) highlights that while security logs are critical for detecting incidents, manual review is inefficient due to the sheer volume of data. Organizations require automated tools to centralize logs and parse them into a standard format to facilitate analysis.

### 2.2 Rule-Based Detection
According to NIST SP 800-94 (Scarfone & Mell, 2007), rule-based detection is effective for identifying known attack patterns, such as brute-force login attempts. However, this approach can generate false positives if thresholds are not tuned. Therefore, our system uses configurable thresholds and attaches evidence to every alert, allowing analysts to verify the activity.

### 2.3 Data Sources and Tools
For evaluating detection rules, realistic test data is essential. We utilize the public Security-Gym dataset (j-klawson, 2024), which contains ground-truth labeled Linux authentication logs. Our implementation relies on Python's built-in `csv` and `sqlite3` libraries (Python Software Foundation, 2024), ensuring lightweight processing without the need for external server dependencies.

---

## Chapter 3: Requirements and Methodology

### 3.1 Development Approach
The project follows an iterative development approach. The system was divided into modules: data ingestion, normalization, detection, and storage. This ensures that the parser can be tested independently before the detection rules are applied.

### 3.2 Data Source and Dataset Schema
We utilized the public "Security-Gym" dataset, converting a sample into a CSV file (`public_sample.csv`, 804 valid events). We also created a synthetic dataset (`synthetic_demo.csv`, 13 events) to test all four detection rules and malformed input handling (`malformed_test.csv`, 4 valid + 3 malformed rows) and boundary behavior (`boundary_test.csv`).

### 3.3 Functional Requirements
1. Parse CSV log files and handle malformed lines safely.
2. Normalize fields (`timestamp`, `source`, `event_type`, `username`, `source_ip`, `message`).
3. Apply four detection rules (R1, R2, R3, R5) with configurable thresholds.
4. Generate alerts with unique IDs, severity, and supporting evidence.
5. Save alerts to a persistent output file (JSON and SQLite).
6. Provide a CLI to run the analysis on a chosen input file.

---

## Chapter 4: System Design

### 4.1 Architecture
The system uses a linear pipeline:
Log Input -> Parser & Validator -> Normalizer -> Detection Engine -> Alert Manager -> Storage -> Summary

### 4.2 Detection Rules
- **R1 (Repeated Failed Logins):** 5 failures within 10 minutes (`R1_THRESHOLD = 5`, `R1_WINDOW_MINUTES = 10`).
- **R2 (Successful Login After Failures):** 3 failures followed by a success within 10 minutes (`R2_FAIL_THRESHOLD = 3`, `R2_WINDOW_MINUTES = 10`).
- **R3 (Privileged Account Change):** Any `PRIVILEGE_CHANGE`, `ACCOUNT_CREATED`, `ADMIN_ADDED`, `GROUP_ADD` event, or messages containing privilege/admin keywords (excluding failed-login messages).
- **R5 (Repeated Access Denied):** 3 access denials within 10 minutes (`R5_THRESHOLD = 3`, `R5_WINDOW_MINUTES = 10`).

### 4.3 Event and Alert Schema
**Normalized Event:** `timestamp`, `source`, `event_type`, `username`, `source_ip`, `message`.

**Alert:** `alert_id`, `timestamp`, `rule`, `severity`, `entity`, `evidence`.

---

## Chapter 5: Implementation

### 5.1 Tools and Environment
- **Language:** Python 3 (verified on Python 3.15)
- **Libraries:** `csv`, `os`, `json`, `datetime`, `uuid`, `sqlite3`
- **Testing:** `pytest`
- **Version Control:** Git and GitHub

### 5.2 The Parser Module (Week 5)
The parser (`src/parser.py`) reads the CSV file, validates the presence of required fields, and normalizes the data into a standard Python dictionary. If a row is missing required fields, it is counted as malformed and skipped, ensuring the program does not crash.

**Sample Output from Parser:**

    {'timestamp': '2012-12-30T20:45:46.249134-05:00', 'source': 'linux-server', 'event_type': 'LOGIN_FAILED', 'username': 'root', 'source_ip': '192.168.2.102', 'message': 'Failed password for root from 192.168.2.102...'}

**Parsing Summary (public_sample.csv):** 804 valid events, 0 malformed rows.

### 5.3 The Normalizer Module (Week 6)
`src/normalizer.py` converts each raw record into a common event structure with a parsed `datetime` object for `timestamp`. Invalid or missing timestamps are skipped safely.

**Functions:** `normalize_record(raw)` and `normalize_records(raw_records)`.

### 5.4 The Detection Rules Module (Weeks 6–7)
`src/rules.py` implements the four detection rules as pure functions over the normalized event list. Each rule returns alerts with an ID, severity, entity, and evidence.

**Implemented rules:**
- `rule_r1_failed_logins(events)` -> severity Medium
- `rule_r2_success_after_failures(events)` -> severity High
- `rule_r3_privilege_change(events)` -> severity High
- `rule_r5_access_denied(events)` -> severity Low

Thresholds and windows are module-level constants at the top of `src/rules.py`, making them easy to tune.

### 5.5 Storage Module (Week 8)
`src/storage.py` provides two persistence functions:
- `save_alerts_json(alerts, out_path)` — writes alerts to `output/alerts.json`.
- `save_alerts_sqlite(alerts, db_path)` — writes alerts to SQLite table `alerts` in `output/alerts.db`.

The SQLite table stores `alert_id`, `timestamp`, `rule`, `severity`, `entity`, and `evidence` (as JSON text).

### 5.6 Pipeline and CLI (Week 8)
- `src/run_pipeline.py` orchestrates parser -> normalizer -> rules -> storage and prints a summary (events processed, alerts generated, counts by rule and severity).
- `src/main.py` is the user-facing CLI: `python src\main.py data\synthetic_demo.csv`.

**Example CLI Output (synthetic_demo.csv):**

    Normalized events: 13
    Total alerts: 4
    Alerts by rule: {'R1': 1, 'R2': 1, 'R3': 1, 'R5': 1}
    Alerts by severity: {'Medium': 1, 'High': 2, 'Low': 1}
    Saved JSON: D:\CYBER-SECURITY-PROJECT\output\alerts.json
    Saved SQLite: D:\CYBER-SECURITY-PROJECT\output\alerts.db

### 5.7 Evaluation Script (Week 10)
`src/evaluate.py` computes TP/FP/TN/FN, precision, recall, F1, false-positive rate, and processing time on `data/labeled_eval.csv`, saving results to `output/evaluation_results.json`.

---

## Chapter 6: Testing and Results

### 6.1 Test Environment
- OS: Windows
- Python: 3.15.2 (Hina) / 3.15.3 (Zainab)
- pytest: 9.2.0

### 6.2 Test Categories Covered
The Week 9 test suite (`tests/test_system.py`, along with `tests/test_rules.py` and `tests/test_parser.py`) covers all seven required categories:

| Category | Test |
|---|---|
| Positive | `test_positive_r1`, `test_positive_r2`, `test_positive_r3`, `test_positive_r5` |
| Negative | `test_negative_normal_activity` |
| Boundary | `test_boundary_r1` (u4=4, u5=5, u6=6 failures) |
| Malformed input | `test_malformed_input` (4 valid, 3 malformed) |
| Integration | `test_integration_full_pipeline` (JSON + SQLite saved) |
| Performance | `test_performance_public_sample` (< 5 seconds for 804 events) |
| Repeatability | `test_repeatability` (two runs give identical alert signatures) |

### 6.3 Test Results
Running `python -m pytest tests\ -v` produced **19 passed** (1 parser test, 8 rule tests, 10 system tests).

Sample alerts from `synthetic_demo.csv` (`output/alerts.json`):
- **R1** — bob (192.168.1.60), Medium, evidence: 5 failed password messages
- **R2** — ali, High, evidence: 3 failed + 1 accepted password messages
- **R3** — admin2, High, evidence: "New admin account created"
- **R5** — ali (192.168.1.50), Low, evidence: 3 × "Permission denied"

### 6.4 Known Limitations
- Rule-based detection only; no ML or anomaly baselining.
- Uses synthetic/public sample data only.
- Alerts are indicators, not proof of attack.
- Parser extracts usernames only from SSH-style messages; R3/R5 rely on message keywords when `event_type` is `UNKNOWN`.

**Evaluation Scope and Limitations.** The evaluation in §6.5 uses `data/labeled_eval.csv`, a small hand-crafted set of 16 events (13 suspicious, 3 normal) designed to exercise all four rules. Precision=1.0, Recall=1.0, F1=1.0, and FPR=0.0 on this set demonstrate functional correctness of the rules on clear, unambiguous patterns; they are not a statistical validation. Because only 3 negative events were included, the FPR estimate is not reliable. On the broader public sample (`public_sample.csv`, 804 events), an earlier version of R3 using the keyword `"admin"` produced 54 false positives by matching failed SSH login attempts for a username called `admin`; this was identified and fixed by removing `"admin"` from the R3 keywords and excluding failed-login events from privilege-change detection.

### 6.5 Evaluation Metrics (Week 10)
We evaluated the system on a labeled synthetic dataset (`data/labeled_eval.csv`, 16 events, 13 suspicious and 3 normal) using a **rule-level** comparison: each expected rule (R1, R2, R3, R5) was checked against the rules actually triggered by the pipeline. TP counts expected rules that fired, FP counts rules that fired without being expected, FN counts expected rules that did not fire, and TN counts normal events not flagged.

**Rule-Level Confusion Matrix:**

| | Actual Positive | Actual Negative |
|---|---|---|
| **Predicted Positive** | TP = 4 | FP = 0 |
| **Predicted Negative** | FN = 0 | TN = 3 |

**Metrics:**
- **Precision** = TP / (TP + FP) = 1.0
- **Recall** = TP / (TP + FN) = 1.0
- **F1** = 2 × (P × R) / (P + R) = 1.0
- **False-Positive Rate** = FP / (FP + TN) = 0.0
- **Processing Time** = < 0.01 seconds for 16 events

---

## Chapter 7: Discussion and Future Work

### 7.1 Discussion
The system achieved high precision (1.0) and recall (1.0) on the labeled evaluation set because the detection rules are deterministic and the dataset contains clear patterns. False negatives can arise when event messages do not match keyword heuristics (R3 and R5 rely on message keywords when `event_type` is `UNKNOWN`). False positives can arise if thresholds are set too low on noisy real-world logs, or if keywords match unrelated messages (for example, the `"admin"` keyword in an earlier version of R3 matched failed SSH login attempts for a username called `admin`). Configurable thresholds and evidence attachment allow analysts to verify alerts before acting. The tool is lightweight, reproducible, and suitable for educational use and small-scale analysis.

### 7.2 Future Work
- Add more detection rules and configurable severity mapping.
- Add a Streamlit dashboard for alert visualization.
- Integrate with real SIEM log sources (with authorization).
- Add ML-based anomaly detection.
- Expand labeled datasets and automate metric reporting.

---

## Chapter 8: Conclusion

### 8.1 Conclusion
We designed, implemented, tested, and evaluated a Python-based security log analyzer with four configurable detection rules (R1, R2, R3, R5), evidence-backed alerts, JSON and SQLite storage, a CLI, and a 19-test suite. All required test categories (positive, negative, boundary, malformed, integration, performance, repeatability) passed, and evaluation on a small hand-crafted labeled set (16 events) achieved precision, recall, and F1 of 1.0 with a false-positive rate of 0.0, demonstrating functional correctness on clear patterns. This is not a statistical validation, and the broader public sample revealed and led to fixing an R3 false-positive source (see Chapter 6.4).

---

## Reproducibility
- Python 3.x (verified 3.15.3)
- Install: `python -m pip install pytest`
- Run: `python src\main.py data\synthetic_demo.csv`
- Evaluate: `python src\evaluate.py`
- Tests: `python -m pytest tests\ -v`
- All results reproducible from a clean clone.

---

## References
1. Kent, K., & Souppaya, M. (2006). *NIST SP 800-92: Guide to Computer Security Log Management*. NIST.
2. Scarfone, K., & Mell, P. (2007). *NIST SP 800-94: Guide to Intrusion Detection and Prevention Systems*. NIST.
3. Cichonski, P., Millar, T., Grance, T., & Scarfone, K. (2012). *NIST SP 800-61: Computer Security Incident Handling Guide*. NIST.
4. j-klawson. (2024). *Security-Gym* dataset. GitHub.
5. Python Software Foundation. (2024). `csv`, `sqlite3`, `datetime`, `json` documentation.

---

## Appendices
See `docs/appendices.md` for test cases, data dictionary, rule configuration, and the team contribution statement.
