import re
from datetime import datetime
from collections import defaultdict

def parse_log_line(log_line):
    """Parse authentication log line"""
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

def detect_brute_force(log_file, threshold=5, time_window=300):
    """
    Detect brute force attacks
    
    Parameters:
    - threshold: Number of failed attempts to trigger alert (default: 5)
    - time_window: Time window in seconds (default: 300 = 5 minutes)
    """
    
    print(f"🔍 Analyzing logs for brute force attacks...")
    print(f"   Threshold: {threshold} failed logins")
    print(f"   Time window: {time_window} seconds ({time_window//60} minutes)\n")
    
    # Store failed login attempts per IP
    ip_attempts = defaultdict(list)
    
    # Read and parse log file
    with open(log_file, "r") as file:
        for line in file:
            log = parse_log_line(line)
            
            if log and log['action'] == 'failed_login':
                # Convert timestamp to datetime object
                timestamp = datetime.strptime(log['timestamp'], '%Y-%m-%d %H:%M:%S')
                
                # Store this attempt
                ip_attempts[log['ip']].append({
                    'timestamp': timestamp,
                    'username': log['username']
                })
    
    # Analyze each IP for brute force
    alerts = []
    
    for ip, attempts in ip_attempts.items():
        # Sort attempts by time
        attempts.sort(key=lambda x: x['timestamp'])
        
        # Check sliding time window
        for i in range(len(attempts)):
            # Count attempts in time window starting from this attempt
            count = 0
            start_time = attempts[i]['timestamp']
            
            for j in range(i, len(attempts)):
                time_diff = (attempts[j]['timestamp'] - start_time).total_seconds()
                
                if time_diff <= time_window:
                    count += 1
                else:
                    break
            
            # If threshold exceeded, create alert
            if count >= threshold:
                alert = {
                    'ip': ip,
                    'failed_attempts': count,
                    'start_time': start_time,
                    'end_time': attempts[i + count - 1]['timestamp'],
                    'targeted_users': list(set([a['username'] for a in attempts[i:i+count]]))
                }
                alerts.append(alert)
                break  # Only alert once per IP
    
    return alerts

def save_alerts(alerts, output_file):
    """Save alerts to file"""
    with open(output_file, "w", encoding="utf-8") as file:
        file.write("=" * 70 + "\n")
        file.write("🚨 BRUTE FORCE ATTACK ALERTS\n")
        file.write("=" * 70 + "\n\n")
        
        if not alerts:
            file.write("✅ No brute force attacks detected.\n")
        else:
            for i, alert in enumerate(alerts, 1):
                file.write(f"ALERT #{i}\n")
                file.write(f"  Attacker IP: {alert['ip']}\n")
                file.write(f"  Failed Attempts: {alert['failed_attempts']}\n")
                file.write(f"  Time Range: {alert['start_time']} to {alert['end_time']}\n")
                file.write(f"  Targeted Users: {', '.join(alert['targeted_users'])}\n")
                file.write(f"  Severity: {'🔴 CRITICAL' if alert['failed_attempts'] >= 10 else '🟡 HIGH'}\n")
                file.write("\n")
        
        file.write("=" * 70 + "\n")
    
    print(f"💾 Alerts saved to {output_file}")

# Main execution
if __name__ == "__main__":
    log_file = "logs/raw/auth.log"
    alert_file = "logs/parsed/brute_force_alerts.txt"

    # Detect brute force attacks
    alerts = detect_brute_force(log_file, threshold=5, time_window=300)
    
    # Display alerts on console
    print("=" * 70)
    print("🚨 BRUTE FORCE DETECTION RESULTS")
    print("=" * 70)
    
    if not alerts:
        print("✅ No brute force attacks detected.")
    else:
        print(f"\n⚠️  FOUND {len(alerts)} BRUTE FORCE ATTACK(S)!\n")
        
        for i, alert in enumerate(alerts, 1):
            print(f"🔴 ALERT #{i}")
            print(f"   Attacker IP: {alert['ip']}")
            print(f"   Failed Attempts: {alert['failed_attempts']} attempts")
            print(f"   Time Range: {alert['start_time']} to {alert['end_time']}")
            print(f"   Targeted Users: {', '.join(alert['targeted_users'])}")
            print(f"   Severity: {'🔴 CRITICAL' if alert['failed_attempts'] >= 10 else '🟡 HIGH'}")
            print()
    
    print("=" * 70)
    
    # Save alerts to file
    save_alerts(alerts, alert_file)
    
    print("✅ Brute force detection complete!")