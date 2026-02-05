# A single log entry
log_entry = {
    "ip": "192.168.1.50",
    "timestamp": "2025-01-26 10:30:45",
    "action": "failed_login",
    "username": "admin"
}

print("📋 Log Entry:")
print(f"IP Address: {log_entry['ip']}")
print(f"Time: {log_entry['timestamp']}")
print(f"Action: {log_entry['action']}")
print(f"User: {log_entry['username']}")

# Multiple log entries
logs = [
    {"ip": "192.168.1.50", "action": "failed_login"},
    {"ip": "192.168.1.51", "action": "success_login"},
    {"ip": "192.168.1.50", "action": "failed_login"}
]

print("\\n🔍 All Logs:")
for log in logs:
    print(f"{log['ip']} → {log['action']}")