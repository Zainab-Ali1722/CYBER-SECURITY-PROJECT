# Dataset Source Note (v1)

**Dataset Version:** v1

**Primary Source:** Security-Gym Dataset v4 (Hugging Face: `j-klawson/security-gym-v4`).

**Format:** Originally a SQLite database (`.db`), converted to CSV via a Python script (`src/convert_dataset.py`).

**Data Used:** The dataset contains ground-truth labeled Linux authentication logs (`auth.log`). We extracted the first 5,000 rows to test our parser and detection rules.

**Purpose:** Using a real, public dataset allows us to test our rules (R1, R2, R3, R5) against realistic attack patterns (such as SSH brute force) and calculate accurate evaluation metrics (Precision, Recall) without violating privacy or using confidential corporate data.

**Secondary Source (Testing):** We also created a small synthetic CSV (`data/sample.csv`) with 20 rows. This is used strictly for quick unit testing to ensure the parser handles malformed rows and specific edge cases safely.
