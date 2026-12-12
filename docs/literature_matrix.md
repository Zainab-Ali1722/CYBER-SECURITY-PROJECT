# Literature Matrix

| Source (Author/Year) | Title / Topic | Key Findings / Concepts | Relevance to Our Project |
| :--- | :--- | :--- | :--- |
| Kent & Souppaya (2006) | NIST SP 800-92: Guide to Computer Security Log Management | Logs are critical for detecting incidents, but manual review is inefficient. Logs must be centralized and parsed into a standard format. | Supports our problem statement (manual review is too slow) and validates our normalization pipeline. |
| Scarfone & Mell (2007) | NIST SP 800-94: Guide to Intrusion Detection and Prevention Systems (IDPS) | Rule-based detection is effective for known patterns (like brute force), but can generate false positives if thresholds are not tuned. | Validates our rule-based approach (R1, R2) and the need to test for false positives (precision/recall). |
| Python Software Foundation | Python 3: `csv` module documentation | Built-in tools for reading and writing tabular data without external dependencies. | Justifies our choice of Python and CSV for the input layer. |
| Python Software Foundation | Python 3: `sqlite3` module documentation | Lightweight, disk-based database that doesn't require a separate server process. | Justifies our choice of SQLite for the alert storage layer. |
| j-klawson (2024) | Security-Gym Dataset (v4) | A ground-truth-labeled Linux server log dataset containing normal behavior and simulated attacks (like SSH brute force). | Provides the real-world test data for our parser and rule engine, allowing us to calculate precision and recall accurately. |
