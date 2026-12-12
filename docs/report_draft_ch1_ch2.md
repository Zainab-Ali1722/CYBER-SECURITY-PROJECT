# Report Draft: Chapters 1 & 2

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
