import re
from datetime import datetime
from collections import defaultdict

def parse_nginx_log(log_line):
    """Parse nginx access log"""
    pattern = r'([\d.]+) .+ \[(.+?)\] "(\w+) (.+?) HTTP.+?" (\d+)'
    match = re.search(pattern, log_line)
    
    if match:
        return {
            "ip": match.group(1),
            "timestamp": match.group(2),
            "method": match.group(3),
            "path": match.group(4),
            "status_code": match.group(5)
        }
    return None

def detect_unauthorized_access(log_file, threshold=3):
    """
    Detect unauthorized access attempts
    
    Parameters:
    - threshold: Number of unauthorized attempts to trigger alert (default: 3)
    """
    
    print(f"🔍 Analyzing logs for unauthorized access attempts...")
    print(f"   Threshold: {threshold} unauthorized attempts\n")
    
    # Unauthorized status codes
    unauthorized_codes = ['401', '403', '404']
    
    # Suspicious paths
    suspicious_paths = ['/admin', '/config', '/etc/passwd', '/wp-admin', '/../']
    
    # Store unauthorized attempts per IP
    ip_attempts = defaultdict(list)
    
    # Read and parse log file
    with open(log_file, "r") as file:
        for line in file:
            log = parse_nginx_log(line)
            
            if log:
                # Check if unauthorized or suspicious
                is_unauthorized = log['status_code'] in unauthorized_codes
                is_suspicious = any(sus_path in log['path'] for sus_path in suspicious_paths)
                
                if is_unauthorized or is_suspicious:
                    ip_attempts[log['ip']].append({
                        'timestamp': log['timestamp'],
                        'method': log['method'],
                        'path': log['path'],
                        'status_code': log['status_code']
                    })
    
    # Generate alerts
    alerts = []
    
    for ip, attempts in ip_attempts.items():
        if len(attempts) >= threshold:
            # Categorize attempts
            paths_accessed = [a['path'] for a in attempts]
            status_codes = [a['status_code'] for a in attempts]
            
            alert = {
                'ip': ip,
                'total_attempts': len(attempts),
                'unique_paths': len(set(paths_accessed)),
                'paths': list(set(paths_accessed)),
                'status_codes': list(set(status_codes)),
                'first_attempt': attempts[0]['timestamp'],
                'last_attempt': attempts[-1]['timestamp']
            }
            alerts.append(alert)
    
    return alerts

def categorize_threat(alert):
    """Categorize threat severity"""
    suspicious_keywords = ['admin', 'config', 'passwd', 'wp-admin', '..']
    
    high_risk_paths = sum(1 for path in alert['paths'] 
                         if any(keyword in path.lower() for keyword in suspicious_keywords))
    
    if high_risk_paths >= 2 or alert['total_attempts'] >= 5:
        return '🔴 CRITICAL'
    elif high_risk_paths >= 1 or alert['total_attempts'] >= 3:
        return '🟡 HIGH'
    else:
        return '🟢 MEDIUM'

def save_alerts(alerts, output_file):
    """Save alerts to file"""
    with open(output_file, "w", encoding='utf-8') as file:
        file.write("=" * 70 + "\n")
        file.write("🚫 UNAUTHORIZED ACCESS ALERTS\n")
        file.write("=" * 70 + "\n\n")
        
        if not alerts:
            file.write("✅ No unauthorized access attempts detected.\n")
        else:
            for i, alert in enumerate(alerts, 1):
                severity = categorize_threat(alert)
                
                file.write(f"ALERT #{i}\\")
                file.write(f"  Attacker IP: {alert['ip']}\n")
                file.write(f"  Total Attempts: {alert['total_attempts']}\n")
                file.write(f"  Unique Paths: {alert['unique_paths']}\n")
                file.write(f"  Paths Accessed: {', '.join(alert['paths'])}\n")
                file.write(f"  HTTP Status Codes: {', '.join(alert['status_codes'])}\n")
                file.write(f"  Time Range: {alert['first_attempt']} to {alert['last_attempt']}\n")
                file.write(f"  Severity: {severity}\n")
                file.write("\n")
        
        file.write("=" * 70 + "\n")
    
    print(f"💾 Alerts saved to {output_file}")

# Main execution
if __name__ == "__main__":
    log_file = "logs/raw/nginx.log"
    alert_file = "logs/parsed/unauthorized_access_alerts.txt"
    
    # Detect unauthorized access
    alerts = detect_unauthorized_access(log_file, threshold=3)
    
    # Display alerts on console
    print("=" * 70)
    print("🚫 UNAUTHORIZED ACCESS DETECTION RESULTS")
    print("=" * 70)
    
    if not alerts:
        print("✅ No unauthorized access attempts detected.")
    else:
        print(f"\n⚠️  FOUND {len(alerts)} UNAUTHORIZED ACCESS PATTERN(S)!\\n")
        
        for i, alert in enumerate(alerts, 1):
            severity = categorize_threat(alert)
            
            print(f"🔴 ALERT #{i}")
            print(f"   Attacker IP: {alert['ip']}")
            print(f"   Total Attempts: {alert['total_attempts']}")
            print(f"   Unique Paths: {alert['unique_paths']}")
            print(f"   Paths Accessed: {', '.join(alert['paths'])}")
            print(f"   HTTP Status Codes: {', '.join(alert['status_codes'])}")
            print(f"   Time Range: {alert['first_attempt']} to {alert['last_attempt']}")
            print(f"   Severity: {severity}")
            print()
    
    print("=" * 70)
    
    # Save alerts to file
    save_alerts(alerts, alert_file)
    
    print("\n✅ Unauthorized access detection complete!")