import re
from datetime import datetime
from collections import defaultdict

def parse_firewall_log(log_line):
    """Parse firewall log line"""
    pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\w+) ([\d.]+) (\d+) (\w+) (\w+)'
    match = re.search(pattern, log_line)
    
    if match:
        return {
            "timestamp": match.group(1),
            "action": match.group(2),
            "ip": match.group(3),
            "port": match.group(4),
            "protocol": match.group(5),
            "threat_type": match.group(6)
        }
    return None

def detect_port_scan(log_file, threshold=5, time_window=60):
    """
    Detect port scanning attacks
    
    Parameters:
    - threshold: Number of different ports to trigger alert (default: 5)
    - time_window: Time window in seconds (default: 60 seconds)
    """
    
    print(f"🔍 Analyzing logs for port scan attacks...")
    print(f"   Threshold: {threshold} different ports")
    print(f"   Time window: {time_window} seconds\n")
    
    # Store connection attempts per IP
    ip_attempts = defaultdict(list)
    
    # Read and parse log file
    with open(log_file, "r") as file:
        for line in file:
            log = parse_firewall_log(line)
            
            if log:
                # Convert timestamp to datetime object
                timestamp = datetime.strptime(log['timestamp'], '%Y-%m-%d %H:%M:%S')
                
                # Store this attempt
                ip_attempts[log['ip']].append({
                    'timestamp': timestamp,
                    'port': log['port'],
                    'action': log['action']
                })
    
    # Analyze each IP for port scanning
    alerts = []
    
    for ip, attempts in ip_attempts.items():
        # Sort attempts by time
        attempts.sort(key=lambda x: x['timestamp'])
        
        # Check sliding time window
        for i in range(len(attempts)):
            start_time = attempts[i]['timestamp']
            unique_ports = set()
            end_time = start_time
            
            for j in range(i, len(attempts)):
                time_diff = (attempts[j]['timestamp'] - start_time).total_seconds()
                
                if time_diff <= time_window:
                    unique_ports.add(attempts[j]['port'])
                    end_time = attempts[j]['timestamp']
                else:
                    break
            
            # If threshold exceeded, create alert
            if len(unique_ports) >= threshold:
                alert = {
                    'ip': ip,
                    'unique_ports': len(unique_ports),
                    'ports_scanned': sorted(list(unique_ports)),
                    'start_time': start_time,
                    'end_time': end_time,
                    'total_attempts': len([a for a in attempts[i:j+1]])
                }
                alerts.append(alert)
                break  # Only alert once per IP
    
    return alerts

def save_alerts(alerts, output_file):
    """Save alerts to file"""
    with open(output_file, "w", encoding='utf-8') as file:
        file.write("=" * 70 + "\n")
        file.write("🔍 PORT SCAN ATTACK ALERTS\n")
        file.write("=" * 70 + "\n\n")
        
        if not alerts:
            file.write("✅ No port scan attacks detected.\n")
        else:
            for i, alert in enumerate(alerts, 1):
                file.write(f"ALERT #{i}\n")
                file.write(f"  Scanner IP: {alert['ip']}\n")
                file.write(f"  Unique Ports Scanned: {alert['unique_ports']}\n")
                file.write(f"  Ports: {', '.join(alert['ports_scanned'])}\n")
                file.write(f"  Time Range: {alert['start_time']} to {alert['end_time']}\n")
                file.write(f"  Total Attempts: {alert['total_attempts']}\n")
                file.write(f"  Severity: {'🔴 CRITICAL' if alert['unique_ports'] >= 10 else '🟡 HIGH'}\n")
                file.write("\n")
        
        file.write("=" * 70 + "\n")
    
    print(f"💾 Alerts saved to {output_file}")

# Main execution
if __name__ == "__main__":
    log_file = "logs/raw/firewall.log"
    alert_file = "logs/parsed/port_scan_alerts.txt"
    
    # Detect port scan attacks
    alerts = detect_port_scan(log_file, threshold=4, time_window=60)
    
    # Display alerts on console
    print("=" * 70)
    print("🔍 PORT SCAN DETECTION RESULTS")
    print("=" * 70)
    
    if not alerts:
        print("✅ No port scan attacks detected.")
    else:
        print(f"\n⚠️  FOUND {len(alerts)} PORT SCAN ATTACK(S)!\n")
        
        for i, alert in enumerate(alerts, 1):
            print(f"🔴 ALERT #{i}")
            print(f"   Scanner IP: {alert['ip']}")
            print(f"   Unique Ports Scanned: {alert['unique_ports']}")
            print(f"   Ports: {', '.join(alert['ports_scanned'])}")
            print(f"   Time Range: {alert['start_time']} to {alert['end_time']}")
            print(f"   Total Attempts: {alert['total_attempts']}")
            print(f"   Severity: {'🔴 CRITICAL' if alert['unique_ports'] >= 10 else '🟡 HIGH'}")
            print()
    
    print("=" * 70)
    
    # Save alerts to file
    save_alerts(alerts, alert_file)
    
    print("\n✅ Port scan detection complete!")