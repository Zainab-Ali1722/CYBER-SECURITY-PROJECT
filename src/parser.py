import csv
import os

class LogParser:
    def __init__(self, file_path):
        self.file_path = file_path
        self.valid_events = []
        self.malformed_count = 0

    def parse(self):
        """Reads the CSV, validates rows, and normalizes them."""
        if not os.path.exists(self.file_path):
            print(f"Error: File not found at {self.file_path}")
            return

        with open(self.file_path, mode='r', encoding='utf-8') as file:
            reader = csv.DictReader(file)
            
            for row_num, row in enumerate(reader, start=2):
                # 1. Validation
                required_fields = ['timestamp', 'source', 'event_type', 'username', 'source_ip', 'message']
                if not all(row.get(field) for field in required_fields):
                    self.malformed_count += 1
                    continue
                
                # 2. Analyze the raw message to find real events
                raw_msg = row['message'].strip()
                event_type = "UNKNOWN"
                username = row['username'].strip()
                
                if "Failed password for" in raw_msg:
                    event_type = "LOGIN_FAILED"
                    # Try to extract the real username from the log text
                    try:
                        parts = raw_msg.split("Failed password for ")
                        if len(parts) > 1:
                            user_part = parts[1].split(" from ")[0]
                            if user_part != "invalid user":
                                username = user_part
                    except:
                        pass
                        
                elif "Accepted password for" in raw_msg or "Accepted publickey for" in raw_msg:
                    event_type = "LOGIN_SUCCESS"
                    try:
                        parts = raw_msg.split(" for ")
                        if len(parts) > 1:
                            username = parts[1].split(" from ")[0]
                    except:
                        pass
                
                # 3. Normalization
                event = {
                    "timestamp": row['timestamp'].strip(),
                    "source": row['source'].strip(),
                    "event_type": event_type,
                    "username": username,
                    "source_ip": row['source_ip'].strip(),
                    "message": raw_msg
                }
                self.valid_events.append(event)

    def get_summary(self):
        return {
            "total_valid": len(self.valid_events),
            "total_malformed": self.malformed_count
        }

if __name__ == "__main__":
    dataset_path = "../data/public_sample.csv"
    print(f"Parsing file: {dataset_path}...")
    parser = LogParser(dataset_path)
    parser.parse()
    
    summary = parser.get_summary()
    print("\n--- Parsing Summary ---")
    print(f"Valid Events: {summary['total_valid']}")
    print(f"Malformed/Skipped Rows: {summary['total_malformed']}")
    
    print("\n--- Sample of Parsed Data (Filtered for real logins) ---")
    count = 0
    for event in parser.valid_events:
        if event['event_type'] in ['LOGIN_FAILED', 'LOGIN_SUCCESS']:
            print(event)
            count += 1
            if count == 5: # Stop after showing 5 real events
                break