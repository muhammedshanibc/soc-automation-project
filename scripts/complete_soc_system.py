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
from response_engine import process_alerts_for_response, save_response_report

# ============================================================================
# PARSERS
# ============================================================================

def parse_auth_log(log_line):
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
    pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\w+) ([d.]+) (\d+) (\w+) (\w+)'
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
# MAIN COMPLETE SOC SYSTEM
# ============================================================================

def run_complete_soc_system():
    """Run complete SOC automation system"""
    
    print("=" * 70)
    print("🔒 COMPLETE SOC AUTOMATION SYSTEM")
    print("=" * 70)
    print("📋 Phase 1: Detection")
    print("📋 Phase 2: Threat Intelligence")
    print("📋 Phase 3: Automated Response")
    print("=" * 70)
    print()
    
    all_alerts = []
    
    # ========================================================================
    # PHASE 1: DETECTION
    # ========================================================================
    
    print("🔍 PHASE 1: THREAT DETECTION")
    print("-" * 70)
    
    # Brute Force
    try:
        bf_alerts = detect_brute_force("logs/raw/auth.log", threshold=5, time_window=300)
        print(f"✓ Brute Force: {len(bf_alerts)} alert(s)")
        all_alerts.extend(bf_alerts)
    except Exception as e:
        print(f"✗ Brute Force: Error - {e}")
    
    # Port Scan
    try:
        ps_alerts = detect_port_scan("logs/raw/firewall.log", threshold=4, time_window=60)
        print(f"✓ Port Scan: {len(ps_alerts)} alert(s)")
        all_alerts.extend(ps_alerts)
    except Exception as e:
        print(f"✗ Port Scan: Error - {e}")
    
    # Unauthorized Access
    try:
        ua_alerts = detect_unauthorized_access("logs/raw/nginx.log", threshold=3)
        print(f"✓ Unauthorized Access: {len(ua_alerts)} alert(s)")
        all_alerts.extend(ua_alerts)
    except Exception as e:
        print(f"✗ Unauthorized Access: Error - {e}")
    
    print(f"\n📊 Total Alerts: {len(all_alerts)}")
    print()
    
    if not all_alerts:
        print("✅ No threats detected. System is secure!")
        return
    
    # ========================================================================
    # PHASE 2: THREAT INTELLIGENCE ENRICHMENT
    # ========================================================================
    
    print("🌐 PHASE 2: THREAT INTELLIGENCE ENRICHMENT")
    print("-" * 70)
    
    enriched_alerts = enrich_alerts_with_ti(all_alerts, alert_type="complete_soc")
    
    # ========================================================================
    # PHASE 3: AUTOMATED RESPONSE
    # ========================================================================
    
    print("🤖 PHASE 3: AUTOMATED RESPONSE")
    print("-" * 70)
    
    actions = process_alerts_for_response(enriched_alerts)
    
    # ========================================================================
    # SAVE REPORTS
    # ========================================================================
    
    print("=" * 70)
    print("💾 GENERATING REPORTS")
    print("=" * 70)
    
    # Complete detection report
    with open("logs/parsed/complete_soc_report.json", 'w', encoding='utf-8') as f:
        json.dump(enriched_alerts, f, indent=2)
    print("✓ Complete report: logs/parsed/complete_soc_report.json")
    
    # Response actions report
    save_response_report(actions, "logs/parsed/automated_response_report.txt")
    
    # Executive summary
    generate_executive_summary(enriched_alerts, actions)
    
    print("\n" + "=" * 70)
    print("✅ COMPLETE SOC SYSTEM EXECUTION FINISHED")
    print("=" * 70)

def generate_executive_summary(alerts, actions):
    """Generate executive summary"""
    
    output_file = "logs/parsed/executive_summary.txt"
    
    with open(output_file, "w", encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("🔒 SECURITY OPERATIONS CENTER - EXECUTIVE SUMMARY\n")
        f.write("=" * 70 + "\n\n")
        
        # Detection summary
        f.write("📊 DETECTION SUMMARY\\n")
        f.write("-" * 70 + "\n")
        f.write(f"Total Threats Detected: {len(alerts)}\n\n")
        
        attack_types = {}
        for alert in alerts:
            atype = alert['attack_type']
            attack_types[atype] = attack_types.get(atype, 0) + 1
        
        for atype, count in attack_types.items():
            f.write(f"  - {atype}: {count}\n")
        f.write("\n")
        
        # Threat Intelligence summary
        f.write("🌐 THREAT INTELLIGENCE SUMMARY\n")
        f.write("-" * 70 + "\n")
        
        threat_levels = {}
        for alert in alerts:
            level = alert.get('threat_level', 'Unknown')
            threat_levels[level] = threat_levels.get(level, 0) + 1
        
        for level, count in threat_levels.items():
            f.write(f"  {level}: {count} threat(s)\n")
        f.write("\n")
        
        # Response summary
        f.write("🤖 AUTOMATED RESPONSE SUMMARY\n")
        f.write("-" * 70 + "\n")
        
        blocked = sum(1 for a in actions if a['action'] == 'BLOCKED')
        no_action = sum(1 for a in actions if a['action'] == 'NO_ACTION')
        failed = sum(1 for a in actions if a['action'] == 'BLOCK_FAILED')
        
        f.write(f"IPs Blocked: {blocked}\n")
        f.write(f"No Action Taken: {no_action}\n")
        if failed > 0:
            f.write(f"Failed Blocks: {failed}\n")
        f.write("\n")
        
        # Top threats
        f.write("⚠️ TOP THREATS\n")
        f.write("-" * 70 + "\n")
        
        # Get alerts that were blocked
        critical_alerts = [a for a in actions if a['action'] == 'BLOCKED']
        
        for i, action in enumerate(critical_alerts[:5], 1):
            alert = action['alert']
            f.write(f"{i}. IP: {alert['ip']}\n")
            f.write(f"   Type: {alert.get('attack_type', 'Unknown')}\n")
            f.write(f"   Threat Level: {alert.get('threat_level', 'Unknown')}\n")
            f.write(f"   Action: Blocked\n\n")
        
        f.write("=" * 70 + "\n")
    
    print(f"✓ Executive summary: {output_file}")

if __name__ == "__main__":
    run_complete_soc_system()