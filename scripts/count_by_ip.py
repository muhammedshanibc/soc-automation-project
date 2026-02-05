# Count failed logins per IP
failed_ips = {}

with open("logs/raw/auth.log", "r") as file:
    for line in file:
        if "failed_login" in line:
            # Split line to get IP (3rd column)
            parts = line.split()
            ip = parts[2]
            
            # Count this IP
            if ip in failed_ips:
                failed_ips[ip] += 1
            else:
                failed_ips[ip] = 1

print("🚨 Failed logins by IP:")
for ip, count in failed_ips.items():
    print(f"  {ip}: {count} attempts")