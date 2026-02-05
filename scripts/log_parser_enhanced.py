import re
import json
import pandas as pd # type: ignore
from collections import Counter

def parse_log_line(log_line):
    """Parse a single log line into structured data"""
    pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([\d.]+) (\w+) (\w+)'
    match = re.search(pattern, log_line)
    
    if match:
        return {
            "timestamp": match.group(1),
            "ip": match.group(2),
            "action": match.group(3),
            "username": match.group(4)
        }
    return None

def parse_log_file(input_file):
    """Parse entire log file and return list of parsed entries"""
    parsed_logs = []
    
    print(f"📂 Reading {input_file}...")
    
    with open(input_file, "r") as file:
        for line_number, line in enumerate(file, 1):
            parsed = parse_log_line(line)
            if parsed:
                parsed_logs.append(parsed)
            else:
                print(f"⚠️  Warning: Could not parse line {line_number}")
    
    print(f"✅ Parsed {len(parsed_logs)} log entries\\n")
    return parsed_logs

def generate_statistics(parsed_logs):
    """Generate security statistics from parsed logs"""
    print("📊 SECURITY STATISTICS")
    print("=" * 50)
    
    # Total counts
    total_logs = len(parsed_logs)
    failed_logins = sum(1 for log in parsed_logs if log['action'] == 'failed_login')
    success_logins = sum(1 for log in parsed_logs if log['action'] == 'success_login')
    
    print(f"Total log entries: {total_logs}")
    print(f"Failed logins: {failed_logins}")
    print(f"Successful logins: {success_logins}")
    print()
    
    # Top IPs with failed logins
    failed_ips = [log['ip'] for log in parsed_logs if log['action'] == 'failed_login']
    ip_counter = Counter(failed_ips)
    
    print("🚨 TOP IPs WITH FAILED LOGINS:")
    for ip, count in ip_counter.most_common(3):
        print(f"  {ip}: {count} attempts")
    print()
    
    # Top targeted usernames
    failed_users = [log['username'] for log in parsed_logs if log['action'] == 'failed_login']
    user_counter = Counter(failed_users)
    
    print("👤 TOP TARGETED USERNAMES:")
    for user, count in user_counter.most_common(3):
        print(f"  {user}: {count} failed attempts")
    print()
    
    # Unique IPs
    unique_ips = set(log['ip'] for log in parsed_logs)
    print(f"🌐 Unique IP addresses: {len(unique_ips)}")
    print("=" * 50)
    print()

def save_to_json(data, output_file):
    """Save parsed logs to JSON file"""
    with open(output_file, "w") as file:
        json.dump(data, file, indent=2)
    print(f"💾 Saved to {output_file}")

def save_to_csv(data, output_file):
    """Save parsed logs to CSV file"""
    df = pd.DataFrame(data)
    df.to_csv(output_file, index=False)
    print(f"💾 Saved to {output_file}")

# Main execution
if __name__ == "__main__":
    # Input and output files
    input_file = "logs/raw/auth.log"
    json_output = "logs/parsed/auth_parsed.json"
    csv_output = "logs/parsed/auth_parsed.csv"
    
    # Parse the log file
    parsed_data = parse_log_file(input_file)
    
    # Generate statistics
    generate_statistics(parsed_data)
    
    # Save in both formats
    save_to_json(parsed_data, json_output)
    save_to_csv(parsed_data, csv_output)
    
    print("🎉 Log parsing complete!")