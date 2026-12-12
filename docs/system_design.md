# System Architecture and Design

## 1. Functional Requirements
Based on the project brief, the system must meet the following requirements:
*   **FR-01:** Allow a user to specify an input CSV log file.
*   **FR-02:** Parse the log format and identify malformed records without crashing.
*   **FR-03:** Normalize relevant fields into a common event structure.
*   **FR-04:** Apply at least four documented detection rules (R1, R2, R3, R5).
*   **FR-05:** Generate an alert for each rule match containing the rule and supporting evidence.
*   **FR-06:** Assign a severity level (High, Medium, Low) to each alert.
*   **FR-07:** Save alerts and analysis results to a persistent output format (CSV).
*   **FR-08:** Report processing errors safely (no sensitive data exposure).
*   **FR-09:** Provide a summary of events processed and alerts generated.

## 2. High-Level Architecture
The system follows a linear, modular pipeline architecture to keep the data ingestion separate from the detection logic.

**Data Flow:**
`Log Input` ➔ `Parser & Validator` ➔ `Normalizer` ➔ `Detection Engine` ➔ `Alert Manager` ➔ `Storage` ➔ `Summary`

*   **Log Input:** Reads the raw CSV data.
*   **Parser & Validator:** Skips malformed rows and keeps only valid records.
*   **Normalizer:** Converts valid records into a standard Python dictionary.
*   **Detection Engine:** Applies the 4 rules (R1, R2, R3, R5).
*   **Alert Manager:** Assigns severity, ID, and evidence.
*   **Storage & Summary:** Saves the output and prints the final counts.

## 3. Normalized Event Schema
To ensure the detection rules work consistently, the Parser must convert every valid log line into this standard Python dictionary format:
*   `timestamp` (String): e.g., "2026-12-12 10:00:01"
*   `source` (String): e.g., "linux-server"
*   `event_type` (String): e.g., "LOGIN_FAILED", "LOGIN_SUCCESS"
*   `username` (String): e.g., "root", "admin"
*   `source_ip` (String): e.g., "192.168.1.50"
*   `message` (String): The raw log text.

## 4. Alert Schema
Every time a rule is triggered, the system will generate an alert with this structure:
*   `alert_id` (String): A unique identifier (e.g., "A001")
*   `timestamp` (String): The time the alert was generated.
*   `rule_name` (String): The rule that triggered (e.g., "R1: Repeated Failed Logins")
*   `severity` (String): "High", "Medium", or "Low"
*   `affected_entity` (String): The username or IP involved.
*   `evidence` (String): The specific log message(s) that caused the trigger.

## 5. Design Decisions
*   **Why Python?** It has built-in libraries (`csv`, `datetime`) perfect for parsing logs without needing heavy external dependencies.
*   **Why CSV Storage?** CSV is lightweight, easy to read, and perfect for an educational prototype.
*   **Why Rule-Based?** As noted in the literature review (NIST SP 800-94), rule-based detection is highly transparent and explainable, which is crucial for an analyst to understand why an alert fired.
