import re
import os
import sys
from datetime import datetime
from collections import defaultdict

# Add parent directory to path
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

from ti_integration import enrich_alerts_with_ti, save_enriched_alerts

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
    """Detect brute force attacks"""
    
    print(f"🔍 Analyzing logs for brute force attacks...")
    print(f"   Threshold: {threshold} failed logins")
    print(f"   Time window: {time_window} seconds ({time_window//60} minutes)\n")
    
    ip_attempts = defaultdict(list)
    
    with open(log_file, "r") as file:
        for line in file:
            log = parse_log_line(line)
            
            if log and log['action'] == 'failed_login':
                timestamp = datetime.strptime(log['timestamp'], '%Y-%m-%d %H:%M:%S')
                
                ip_attempts[log['ip']].append({
                    'timestamp': timestamp,
                    'username': log['username']
                })
    
    alerts = []
    
    for ip, attempts in ip_attempts.items():
        attempts.sort(key=lambda x: x['timestamp'])
        
        for i in range(len(attempts)):
            count = 0
            start_time = attempts[i]['timestamp']
            
            for j in range(i, len(attempts)):
                time_diff = (attempts[j]['timestamp'] - start_time).total_seconds()
                
                if time_diff <= time_window:
                    count += 1
                else:
                    break
            
            if count >= threshold:
                alert = {
                    'ip': ip,
                    'failed_attempts': count,
                    'start_time': str(start_time),
                    'end_time': str(attempts[i + count - 1]['timestamp']),
                    'targeted_users': list(set([a['username'] for a in attempts[i:i+count]]))
                }
                alerts.append(alert)
                break
    
    return alerts

# Main execution
if __name__ == "__main__":
    log_file = "logs/raw/auth.log"
    
    print("=" * 70)
    print("🔒 BRUTE FORCE DETECTOR WITH THREAT INTELLIGENCE")
    print("=" * 70)
    print()
    
    # Step 1: Detect brute force attacks
    alerts = detect_brute_force(log_file, threshold=5, time_window=300)
    
    if not alerts:
        print("✅ No brute force attacks detected.")
    else:
        print(f"⚠️  FOUND {len(alerts)} BRUTE FORCE ATTACK(S)!\n")
        
        # Display basic alerts
        for i, alert in enumerate(alerts, 1):
            print(f"🔴 ALERT #{i} (Before TI Enrichment)")
            print(f"   Attacker IP: {alert['ip']}")
            print(f"   Failed Attempts: {alert['failed_attempts']}")
            print(f"   Targeted Users: {', '.join(alert['targeted_users'])}")
        
        # Step 2: Enrich with Threat Intelligence
        enriched_alerts = enrich_alerts_with_ti(alerts, alert_type="brute_force")
        
        # Step 3: Display enriched alerts
        print("\n" + "=" * 70)
        print("📊 ENRICHED ALERTS WITH THREAT INTELLIGENCE")
        print("=" * 70)
        
        for i, alert in enumerate(enriched_alerts, 1):
            print(f"\n🔴 ALERT #{i} (After TI Enrichment)")
            print(f"   Attacker IP: {alert['ip']}")
            print(f"   Failed Attempts: {alert['failed_attempts']}")
            print(f"   Targeted Users: {', '.join(alert['targeted_users'])}")
            
            if alert.get('threat_intelligence'):
                ti = alert['threat_intelligence']
                print(f"\n   🌐 THREAT INTELLIGENCE:")
                print(f"      Threat Level: {alert['threat_level']}")
                print(f"      Description: {alert['threat_description']}")
                print(f"      Abuse Confidence: {ti['abuse_confidence']}%")
                print(f"      Total Reports: {ti['total_reports']}")
                print(f"      Country: {ti['country']}")
                print(f"      ISP: {ti['isp']}")
            else:
                print(f"\n   🌐 THREAT INTELLIGENCE: {alert['threat_level']}")
        
        # Step 4: Save enriched alerts
        output_file = "logs/parsed/brute_force_alerts_enriched.txt"
        save_enriched_alerts(enriched_alerts, output_file, "brute_force")
    
    print("\n" + "=" * 70)
    print("✅ Brute force detection with TI complete!")
    print("=" * 70)