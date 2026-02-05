import re
import json
from collections import Counter

def detect_log_type(log_line):
    """Detect what type of log this is"""
    if re.search(r'(ALLOW|DENY)', log_line):
        return 'firewall'
    elif re.search(r'(GET|POST|PUT|DELETE)', log_line):
        return 'nginx'
    elif re.search(r'(failed_login|success_login)', log_line):
        return 'auth'
    return 'unknown'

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
    """Parse nginx access log"""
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

def parse_log_file(input_file):
    """Parse any type of log file"""
    parsed_logs = []
    
    print(f"📂 Reading {input_file}...")
    
    with open(input_file, "r") as file:
        for line_number, line in enumerate(file, 1):
            log_type = detect_log_type(line)
            
            if log_type == 'auth':
                parsed = parse_auth_log(line)
            elif log_type == 'firewall':
                parsed = parse_firewall_log(line)
            elif log_type == 'nginx':
                parsed = parse_nginx_log(line)
            else:
                parsed = None
            
            if parsed:
                parsed_logs.append(parsed)
            else:
                print(f"⚠️  Warning: Could not parse line {line_number}")
    
    print(f"✅ Parsed {len(parsed_logs)} log entries")
    return parsed_logs

def generate_statistics(parsed_logs):
    """Generate statistics from any log type"""
    print("📊 SECURITY STATISTICS")
    print("=" * 50)
    
    # Count by log type
    log_types = Counter(log['type'] for log in parsed_logs)
    print("📋 Log Types:")
    for log_type, count in log_types.items():
        print(f"  {log_type}: {count} entries")
    print()
    
    # Firewall statistics
    firewall_logs = [log for log in parsed_logs if log['type'] == 'firewall']
    if firewall_logs:
        denied = sum(1 for log in firewall_logs if log['action'] == 'DENY')
        allowed = sum(1 for log in firewall_logs if log['action'] == 'ALLOW')
        print(f"🔥 Firewall: {denied} blocked, {allowed} allowed")
        
        # Top blocked IPs
        blocked_ips = [log['ip'] for log in firewall_logs if log['action'] == 'DENY']
        ip_counter = Counter(blocked_ips)
        print("   Top blocked IPs:")
        for ip, count in ip_counter.most_common(3):
            print(f"     {ip}: {count} blocks")
        print()
    
    # Web server statistics
    nginx_logs = [log for log in parsed_logs if log['type'] == 'nginx']
    if nginx_logs:
        status_codes = Counter(log['status_code'] for log in nginx_logs)
        print(f"🌐 Web Server:")
        for code, count in status_codes.items():
            print(f"   HTTP {code}: {count} requests")
        print()
    
    # Auth statistics
    auth_logs = [log for log in parsed_logs if log['type'] == 'auth']
    if auth_logs:
        failed = sum(1 for log in auth_logs if log['action'] == 'failed_login')
        success = sum(1 for log in auth_logs if log['action'] == 'success_login')
        print(f"🔐 Authentication: {failed} failed, {success} successful")
    
    print("=" * 50)
    print()

# Main execution
if __name__ == "__main__":
    print("🔍 MULTI-FORMAT LOG PARSER\\n")
    
    # Parse different log files
    log_files = [
        "logs/raw/auth.log",
        "logs/raw/firewall.log",
        "logs/raw/nginx.log"
    ]
    
    all_logs = []
    
    for log_file in log_files:
        try:
            logs = parse_log_file(log_file)
            all_logs.extend(logs)
        except FileNotFoundError:
            print(f"⚠️  {log_file} not found, skipping...\\n")
    
    # Generate combined statistics
    if all_logs:
        generate_statistics(all_logs)
        
        # Save combined results
        output_file = "logs/parsed/all_logs_combined.json"
        with open(output_file, "w") as file:
            json.dump(all_logs, file, indent=2)
        print(f"💾 Saved all logs to {output_file}")
    
    print("🎉 Multi-log parsing complete!")