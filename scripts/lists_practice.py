# List of suspicious IPs
suspicious_ips = ["192.168.1.50", "10.0.0.5", "172.16.0.10"]

print("🚨 Suspicious IPs:")
for ip in suspicious_ips:
    print(f"  - {ip}")

# Add new IP
suspicious_ips.append("8.8.8.8")

print(f"\\nTotal suspicious IPs: {len(suspicious_ips)}")