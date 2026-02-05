import re

print("🔍 Extracting IP addresses...")

with open("logs/raw/auth.log", "r") as file:
    for line in file:
        # Regex pattern for IP address
        ip_match = re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', line)
        if ip_match:
            ip = ip_match.group()
            print(f"Found IP: {ip}")