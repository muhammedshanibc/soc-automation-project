import re
from log_functions import extract_ip, is_failed_login, parse_log_line

print("🔍 Analyzing logs for threats...")

# Read the log file
with open("logs/raw/auth.log", "r") as file:
    for line in file:
        # Parse the line
        log_data = parse_log_line(line)
        
        if log_data:
            # Check if it's a failed login
            if log_data['action'] == 'failed_login':
                print(f"🚨 ALERT: Failed login from {log_data['ip']} by user {log_data['username']} at {log_data['timestamp']}")