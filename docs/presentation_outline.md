\# Presentation Outline (Week 12 — D7)



\## Slide 1: Title

Security Log Analyzer and Automated Alert System

Team: Zainab Ali, Hina

Course: <course name> — <instructor>



\## Slide 2: Problem \& Aim

\- Manual log review is slow and error-prone

\- Aim: build a lightweight rule-based log analyzer with evidence-backed alerts



\## Slide 3: Architecture

Pipeline diagram: Input → Parser → Normalizer → Rules → Alerts → JSON/SQLite → Summary



\## Slide 4: Detection Rules

\- R1 repeated failed logins (5/10 min, Medium)

\- R2 success after failures (3 fails + success/10 min, High)

\- R3 privileged account change (High)

\- R5 repeated access denied (3/10 min, Low)



\## Slide 5: Implementation

\- Python 3, stdlib only (`csv`, `datetime`, `json`, `sqlite3`)

\- Modules: parser.py, normalizer.py, rules.py, storage.py, run\_pipeline.py, main.py, evaluate.py



\## Slide 6: Demo

1\. Normal case — no alert

2\. `synthetic\_demo.csv` — R1, R2, R3, R5 fire

3\. Trace alert evidence from alerts.json

4\. `malformed\_test.csv` — 4 valid, 3 malformed, no crash

5\. Limitation: R3/R5 keyword reliance



\## Slide 7: Testing \& Metrics

\- 19 tests passed (positive, negative, boundary, malformed, integration, performance, repeatability)

\- Evaluation: TP=4, FP=0, FN=0, TN=3; Precision=Recall=F1=1.0; FPR=0.0

\- Processing time < 0.01s for 16 events



\## Slide 8: Ethics \& Limitations

\- Synthetic/public data only

\- No real PII; no blocking actions

\- Rule-based, not production SIEM



\## Slide 9: Conclusion \& Future Work

\- Working prototype with 4 rules, CLI, JSON+SQLite storage, 19 tests

\- Future: more rules, dashboard, real SIEM integration (authorized), ML anomaly detection



\## Slide 10: Team Contributions \& Q\&A

\- Zainab: parser, dataset, storage, CLI, pipeline, integration, report

\- Hina: data conversion, documentation, design, literature, testing support

\- Both: rules, evaluation, demo/viva prep



\## Viva Q\&A Prep

\- Q: Why rule-based? A: transparent, auditable, configurable thresholds, evidence.

\- Q: How are false positives handled? A: thresholds + evidence, analyst verifies.

\- Q: Why R4 is missing? A: We picked R1/R2/R3/R5 (≥4 required); R4 (volume anomaly) can be future work.

\- Q: How do R3/R5 work if parser sets UNKNOWN? A: rules check message keywords (`admin`, `permission denied`).

\- Q: Is this production-ready? A: No — educational prototype, no real-time/blocking.

