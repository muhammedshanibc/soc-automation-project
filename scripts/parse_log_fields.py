import re

print("📊 Parsing log fields...")

with open("logs/raw/auth.log", "r") as file:
    for line in file:
        # Pattern: timestamp IP action username
        pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([\d.]+) (\w+) (\w+)'
        match = re.search(pattern, line)
        
        if match:
            timestamp = match.group(1)
            ip = match.group(2)
            action = match.group(3)
            username = match.group(4)
            
            print(f"Time: {timestamp} | IP: {ip} | Action: {action} | User: {username}")