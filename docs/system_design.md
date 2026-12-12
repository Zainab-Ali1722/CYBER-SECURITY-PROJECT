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

```text
[ Log Input ] (data/public_sample.csv)
     │
     ▼
[ Parser & Validator ] ──(Skips malformed rows)──> [ Error Log ]
     │
     ▼
[ Normalizer ] (Converts to Standard Event Format)
     │
     ▼
[ Detection Engine ] (Applies Rules R1, R2, R3, R5)
     │
     ▼
[ Alert Manager ] (Assigns ID, Severity, and Evidence)
     │
     ▼
[ Storage ] (Saves alerts to output/alerts.csv)
     │
     ▼
[ Summary & Evaluation ] (Prints total alerts and metrics)
