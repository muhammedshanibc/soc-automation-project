import re
import os
import sys
import json
from datetime import datetime
from collections import defaultdict

# Add parent directory to path
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

from ti_integration import enrich_alerts_with_ti

# ============================================================================
# PARSERS
# ============================================================================

def parse_auth_log(log_line):
    """Parse authentication log"""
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

def parse_firewall_log(log_line):
    """Parse firewall log"""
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

def parse_nginx_log(log_line):
    """Parse nginx log"""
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

# ============================================================================
# DETECTION RULES
# ============================================================================

def detect_brute_force(log_file, threshold=5, time_window=300):
    """Detect brute force attacks"""
    ip_attempts = defaultdict(list)
    
    with open(log_file, "r") as file:
        for line in file:
            log = parse_auth_log(line)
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
                alerts.append({
                    'attack_type': 'Brute Force',
                    'ip': ip,
                    'failed_attempts': count,
                    'start_time': str(start_time),
                    'end_time': str(attempts[i + count - 1]['timestamp']),
                    'targeted_users': list(set([a['username'] for a in attempts[i:i+count]]))
                })
                break
    return alerts

def detect_port_scan(log_file, threshold=4, time_window=60):
    """Detect port scanning"""
    ip_attempts = defaultdict(list)
    
    with open(log_file, "r") as file:
        for line in file:
            log = parse_firewall_log(line)
            if log:
                timestamp = datetime.strptime(log['timestamp'], '%Y-%m-%d %H:%M:%S')
                ip_attempts[log['ip']].append({
                    'timestamp': timestamp,
                    'port': log['port'],
                    'action': log['action']
                })
    
    alerts = []
    for ip, attempts in ip_attempts.items():
        attempts.sort(key=lambda x: x['timestamp'])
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
            if len(unique_ports) >= threshold:
                alerts.append({
                    'attack_type': 'Port Scan',
                    'ip': ip,
                    'unique_ports': len(unique_ports),
                    'ports_scanned': sorted(list(unique_ports)),
                    'start_time': str(start_time),
                    'end_time': str(end_time)
                })
                break
    return alerts

def detect_unauthorized_access(log_file, threshold=3):
    """Detect unauthorized access"""
    unauthorized_codes = ['401', '403', '404']
    suspicious_paths = ['/admin', '/config', '/etc/passwd', '/wp-admin', '/../']
    ip_attempts = defaultdict(list)
    
    with open(log_file, "r") as file:
        for line in file:
            log = parse_nginx_log(line)
            if log:
                is_unauthorized = log['status_code'] in unauthorized_codes
                is_suspicious = any(sus in log['path'] for sus in suspicious_paths)
                if is_unauthorized or is_suspicious:
                    ip_attempts[log['ip']].append({
                        'timestamp': log['timestamp'],
                        'method': log['method'],
                        'path': log['path'],
                        'status_code': log['status_code']
                    })
    
    alerts = []
    for ip, attempts in ip_attempts.items():
        if len(attempts) >= threshold:
            alerts.append({
                'attack_type': 'Unauthorized Access',
                'ip': ip,
                'total_attempts': len(attempts),
                'unique_paths': len(set([a['path'] for a in attempts])),
                'paths': list(set([a['path'] for a in attempts])),
                'status_codes': list(set([a['status_code'] for a in attempts]))
            })
    return alerts

# ============================================================================
# MAIN EXECUTION
# ============================================================================

def run_unified_detection():
    """Run all detection rules with TI enrichment"""
    
    print("=" * 70)
    print("🔒 UNIFIED SECURITY DETECTION ENGINE WITH THREAT INTELLIGENCE")
    print("=" * 70)
    print()
    
    all_alerts = []
    
    # Rule 1: Brute Force Detection
    print("🔍 Rule 1: Brute Force Detection")
    print("-" * 70)
    try:
        bf_alerts = detect_brute_force("logs/raw/auth.log", threshold=5, time_window=300)
        print(f"   Result: {len(bf_alerts)} brute force attack(s) detected")
        all_alerts.extend(bf_alerts)
    except FileNotFoundError:
        print("   ⚠️  auth.log not found")
    except Exception as e:
        print(f"   ⚠️  Error: {e}")
    print()
    
    # Rule 2: Port Scan Detection
    print("🔍 Rule 2: Port Scan Detection")
    print("-" * 70)
    try:
        ps_alerts = detect_port_scan("logs/raw/firewall.log", threshold=4, time_window=60)
        print(f"   Result: {len(ps_alerts)} port scan attack(s) detected")
        all_alerts.extend(ps_alerts)
    except FileNotFoundError:
        print("   ⚠️  firewall.log not found")
    except Exception as e:
        print(f"   ⚠️  Error: {e}")
    print()
    
    # Rule 3: Unauthorized Access Detection
    print("🔍 Rule 3: Unauthorized Access Detection")
    print("-" * 70)
    try:
        ua_alerts = detect_unauthorized_access("logs/raw/nginx.log", threshold=3)
        print(f"   Result: {len(ua_alerts)} unauthorized access pattern(s) detected")
        all_alerts.extend(ua_alerts)
    except FileNotFoundError:
        print("   ⚠️  nginx.log not found")
    except Exception as e:
        print(f"   ⚠️  Error: {e}")
    print()
    
    # Summary before TI enrichment
    print("=" * 70)
    print(f"📊 TOTAL ALERTS DETECTED: {len(all_alerts)}")
    print("=" * 70)
    
    if all_alerts:
        # Display alerts before enrichment
        print("\n🚨 ALERTS BEFORE THREAT INTELLIGENCE ENRICHMENT:")
        print("-" * 70)
        for i, alert in enumerate(all_alerts, 1):
            print(f"\\nAlert #{i}:")
            print(f"  Type: {alert['attack_type']}")
            print(f"  IP: {alert['ip']}")
        
        # Enrich with Threat Intelligence
        enriched_alerts = enrich_alerts_with_ti(all_alerts, alert_type="unified")
        
        # Display enriched alerts
        print("\n" + "=" * 70)
        print("🌐 ALERTS AFTER THREAT INTELLIGENCE ENRICHMENT:")
        print("=" * 70)
        
        for i, alert in enumerate(enriched_alerts, 1):
            print(f"\n{'='*70}")
            print(f"ALERT #{i}")
            print(f"{'='*70}")
            print(f"Attack Type: {alert['attack_type']}")
            print(f"Source IP: {alert['ip']}")
            
            # Display attack-specific details
            if alert['attack_type'] == 'Brute Force':
                print(f"Failed Attempts: {alert['failed_attempts']}")
                print(f"Targeted Users: {', '.join(alert['targeted_users'])}")
            elif alert['attack_type'] == 'Port Scan':
                print(f"Unique Ports Scanned: {alert['unique_ports']}")
                print(f"Ports: {', '.join(alert['ports_scanned'])}")
            elif alert['attack_type'] == 'Unauthorized Access':
                print(f"Total Attempts: {alert['total_attempts']}")
                print(f"Paths: {', '.join(alert['paths'])}")
            
            # Display TI data
            if alert.get('threat_intelligence'):
                ti = alert['threat_intelligence']
                print(f"\n🌐 THREAT INTELLIGENCE:")
                print(f"   Threat Level: {alert['threat_level']}")
                print(f"   Description: {alert['threat_description']}")
                print(f"   Abuse Confidence: {ti['abuse_confidence']}%")
                print(f"   Total Reports: {ti['total_reports']}")
                print(f"   Country: {ti['country']}")
                print(f"   ISP: {ti['isp']}")
            else:
                print(f"\n🌐 THREAT INTELLIGENCE: {alert.get('threat_level', 'Unknown')}")
        
        # Save to JSON
        output_file = "logs/parsed/unified_detection_report.json"
        with open(output_file, "w", encoding='utf-8') as f:
            json.dump(enriched_alerts, f, indent=2)
        print(f"\n💾 Full report saved to {output_file}")
        
        # Generate summary report
        generate_summary_report(enriched_alerts)
    
    else:
        print("\n✅ No security threats detected!")
    
    print("\n" + "=" * 70)
    print("✅ Unified detection complete!")
    print("=" * 70)

def generate_summary_report(alerts):
    """Generate executive summary report"""
    
    output_file = "logs/parsed/executive_summary.txt"
    
    with open(output_file, "w", encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("🔒 SECURITY EXECUTIVE SUMMARY\n")
        f.write("=" * 70 + "\n\n")
        
        # Overall statistics
        f.write(f"Total Alerts: {len(alerts)}\n\n")
        
        # Count by attack type
        attack_types = {}
        for alert in alerts:
            atype = alert['attack_type']
            attack_types[atype] = attack_types.get(atype, 0) + 1
        
        f.write("Alert Breakdown:\n")
        for atype, count in attack_types.items():
            f.write(f"  - {atype}: {count}\n")
        f.write("\n")
        
        # Threat levels
        threat_levels = {}
        for alert in alerts:
            level = alert.get('threat_level', 'Unknown')
            threat_levels[level] = threat_levels.get(level, 0) + 1
        
        f.write("Threat Level Distribution:\n")
        for level, count in threat_levels.items():
            f.write(f"  {level}: {count} alert(s)\n")
        f.write("\n")
        
        # Top attacking IPs
        f.write("Top Attacking IPs:\\n")
        ip_counts = {}
        for alert in alerts:
            ip = alert['ip']
            ip_counts[ip] = ip_counts.get(ip, 0) + 1
        
        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)
        for ip, count in sorted_ips[:5]:
            f.write(f"  {ip}: {count} alert(s)\n")
        
        f.write("\n" + "=" * 70 + "\n")
    
    print(f"💾 Executive summary saved to {output_file}")

if __name__ == "__main__":
    run_unified_detection()