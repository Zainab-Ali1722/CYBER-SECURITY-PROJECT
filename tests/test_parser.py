import unittest
import sys
import os

# Add the src folder to the path so we can import the parser
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'src')))

from parser import LogParser

class TestLogParser(unittest.TestCase):
    
    def setUp(self):
        # We create a tiny fake CSV file to test specific edge cases
        self.test_file = "test_fixture.csv"
        with open(self.test_file, 'w', encoding='utf-8') as f:
            f.write("timestamp,source,event_type,username,source_ip,message\n")
            # 1. A normal successful event
            f.write("2026-12-12 10:00:00,server1,LOGIN_SUCCESS,admin,192.168.1.1,Accepted password for admin\n")
            # 2. A malformed event (missing source_ip and message)
            f.write("2026-12-12 10:05:00,server1,LOGIN_FAILED,bob,,\n")
            # 3. A failed login event
            f.write("2026-12-12 10:06:00,server1,LOGIN_FAILED,root,192.168.1.2,Failed password for root from 192.168.1.2\n")

    def tearDown(self):
        # Delete the test file after the test is done
        if os.path.exists(self.test_file):
            os.remove(self.test_file)

    def test_parser_handles_valid_and_invalid_rows(self):
        parser = LogParser(self.test_file)
        parser.parse()
        
        summary = parser.get_summary()
        
        # We expect 2 valid events and 1 malformed event (the second row)
        self.assertEqual(summary['total_valid'], 2)
        self.assertEqual(summary['total_malformed'], 1)
        
        # Check if the normalizer correctly extracted the data
        first_event = parser.valid_events[0]
        self.assertEqual(first_event['event_type'], 'LOGIN_SUCCESS')
        self.assertEqual(first_event['username'], 'admin')

if __name__ == '__main__':
    unittest.main()