import sqlite3
import csv

# Connect to the database in the data folder
db_path = "../data/exp_7d_brute_v4.db"
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# Let's see what columns exist in this specific database
cursor.execute("PRAGMA table_info(events)")
columns = cursor.fetchall()
print("Columns in database:", [col[1] for col in columns])

# We will extract the first 5000 rows of Linux auth logs
# We use raw_line to find the event types
query = """
SELECT timestamp, src_ip, raw_line 
FROM events 
WHERE source LIKE '%auth%' 
LIMIT 5000;
"""

try:
    cursor.execute(query)
    rows = cursor.fetchall()
    
    # Write to a CSV file in the data folder
    with open("../data/public_sample.csv", "w", newline='', encoding="utf-8") as f:
        writer = csv.writer(f)
        # Write the header your parser expects
        writer.writerow(['timestamp', 'source', 'event_type', 'username', 'source_ip', 'message'])
        
        for row in rows:
            timestamp = row[0]
            src_ip = row[1]
            raw_line = row[2]
            
            # Figure out event type based on the text in the log
            event_type = "UNKNOWN"
            username = "unknown"
            
            if raw_line:
                if "Failed password" in raw_line:
                    event_type = "LOGIN_FAILED"
                elif "Accepted password" in raw_line:
                    event_type = "LOGIN_SUCCESS"
                
                # Try to extract the username (usually after "for ")
                if "for " in raw_line:
                    parts = raw_line.split("for ")
                    if len(parts) > 1:
                        username = parts[1].split(" ")[0]

            writer.writerow([timestamp, "linux-server", event_type, username, src_ip, raw_line])
            
    print("Success! Created public_sample.csv in the data folder.")
    
except Exception as e:
    print("Error:", e)

conn.close()