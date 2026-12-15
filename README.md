# Security Log Analyzer and Automated Alert System

## 📌 Project Overview
This project is an educational, Python-based prototype designed to automatically analyze security logs and detect suspicious activity. Manual review of logs is time-consuming and error-prone; this tool automates the process by parsing logs, normalizing the data, and applying rule-based detection to generate prioritized alerts for security analysts.

**Note:** This is an academic project and is not intended to replace a commercial SIEM (Security Information and Event Management) platform.

## ⚙️ How It Works
The system follows a modular pipeline architecture:
1. **Input:** Reads synthetic log files in CSV format.
2. **Parser & Normalizer:** Validates records, handles malformed lines without crashing, and converts them into a standard event structure (`timestamp, source, event_type, username, source_ip, message`).
3. **Detection Engine:** Evaluates the events against configurable detection rules.
4. **Alert Manager:** Generates alerts containing the rule ID, severity, timestamp, and supporting evidence.
5. **Storage & Summary:** Saves the alerts to a database (SQLite/CSV) and outputs a summary of events processed and alerts triggered.

## 🚨 Detection Rules
The system implements four transparent detection rules:
*   **R1: Repeated Failed Logins** – Flags a configurable number of failed authentication attempts for one account/IP within a time window.
*   **R2: Successful Login After Failures** – Flags a successful login that immediately follows multiple failed attempts (potential brute-force success).
*   **R3: Privileged Account Change** – Flags the creation of a new account or escalation of privileges.
*   **R5: Repeated Access Denied** – Flags multiple access-denied events for a resource/account in a short period.

## 🛠️ Tech Stack
*   **Language:** Python 3
*   **Libraries:** `csv`, `json`, `datetime`, `re`, `sqlite3`
*   **Testing:** `pytest`
*   **Version Control:** Git & GitHub

## 📂 Repository Structure
```text
CYBER-SECURITY-PROJECT/
├── data/          # Synthetic log datasets and test fixtures
├── docs/          # Project proposal, data dictionary, and reports
├── src/           # Python source code (parser, normalizer, rules, storage, CLI)
├── tests/         # Unit and integration test scripts
├── .gitignore     # Files ignored by Git (e.g., virtual environments, *.db)
└── README.md      # Project documentation
```

---

## 🚀 Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/Zainab-Ali1722/CYBER-SECURITY-PROJECT.git
   cd CYBER-SECURITY-PROJECT
   ```
2. Install testing dependency:
   ```bash
   python -m pip install pytest
   ```