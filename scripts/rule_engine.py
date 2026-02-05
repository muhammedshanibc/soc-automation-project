import re
from datetime import datetime
from collections import defaultdict

# Import detection functions
import sys
sys.path.append('scripts')

def parse_auth_log(log_line):
    """Parse authentication log"""
    pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([\d.]+) (\w+) (\w+)'
    match = re.search(pattern, log_line)
    if match:
        return {
            "type": "auth",
            "timestamp": match.group(1),
            "ip": match.group(2),
            "action": match.group(3),
            "username": match.group(4)
        }
    return None

def parse_firewall_log(log_line):
    """Parse firewall log"""
    pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\w+) ([\d.]+) (\d+) (\w+) (\w+)'
    match = re.search(pattern, log_line)
    if match:
        return {
            "type": "firewall",
            "timestamp": match.group(1),
            "action": match.group(2),
            "ip": match.group(3),
            "port": match.group(4),
            "protocol": match.group(5),
            "threat_type": match.group(6)
        }
    return None

def parse_nginx_log(log_line):
    """Parse nginx log"""
    pattern = r'([\d.]+) .+ \[(.+?)\] "(\w+) (.+?) HTTP.+?" (\d+)'
    match = re.search(pattern, log_line)
    if match:
        return {
            "type": "nginx",
            "ip": match.group(1),
            "timestamp": match.group(2),
            "method": match.group(3),
            "path": match.group(4),
            "status_code": match.group(5)
        }
    return None

def run_all_detections():
    """Run all detection rules"""
    
    print("🔒 SECURITY RULE ENGINE - SCANNING ALL LOGS")
    print("=" * 70)
    print()
    
    total_alerts = 0
    
    # Run Brute Force Detection
    print("🔍 Rule 1: Brute Force Detection")
    print("-" * 70)
    try:
        from brute_force_detector import detect_brute_force
        bf_alerts = detect_brute_force("logs/raw/auth.log", threshold=5, time_window=300)
        print(f"   Result: {len(bf_alerts)} brute force attack(s) detected")
        total_alerts += len(bf_alerts)
    except Exception as e:
        print(f"   Error: {e}")
    print()
    
    # Run Port Scan Detection
    print("🔍 Rule 2: Port Scan Detection")
    print("-" * 70)
    try:
        from port_scan_detector import detect_port_scan
        ps_alerts = detect_port_scan("logs/raw/firewall.log", threshold=4, time_window=60)
        print(f"   Result: {len(ps_alerts)} port scan attack(s) detected")
        total_alerts += len(ps_alerts)
    except Exception as e:
        print(f"   Error: {e}")
    print()
    
    # Run Unauthorized Access Detection
    print("🔍 Rule 3: Unauthorized Access Detection")
    print("-" * 70)
    try:
        from unauthorized_access_detector import detect_unauthorized_access
        ua_alerts = detect_unauthorized_access("logs/raw/nginx.log", threshold=3)
        print(f"   Result: {len(ua_alerts)} unauthorized access pattern(s) detected")
        total_alerts += len(ua_alerts)
    except Exception as e:
        print(f"   Error: {e}")
    print()
    
    # Summary
    print("=" * 70)
    print(f"📊 SUMMARY: {total_alerts} total security alerts generated")
    print("=" * 70)
    print()
    
    # Save summary report
    save_summary_report(total_alerts)

def save_summary_report(total_alerts):
    """Save summary report"""
    with open("logs/parsed/security_summary.txt", "w", encoding='utf-8') as file:
        file.write("=" * 70 + "\n")
        file.write("🔒 SECURITY DETECTION SUMMARY\n")
        file.write("=" * 70 + "\n\n")
        file.write(f"Total Alerts: {total_alerts}\n\n")
        file.write("Individual Reports:\n")
        file.write("  - Brute Force: logs/parsed/brute_force_alerts.txt\n")
        file.write("  - Port Scans: logs/parsed/port_scan_alerts.txt\n")
        file.write("  - Unauthorized Access: logs/parsed/unauthorized_access_alerts.txt\n")
        file.write("\n")
        file.write("=" * 70 + "\n")
    
    print("💾 Summary saved to logs/parsed/security_summary.txt")

if __name__ == "__main__":
    run_all_detections()
    print("\n✅ All detection rules executed successfully!")