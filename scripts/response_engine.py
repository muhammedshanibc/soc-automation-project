import requests
import json
import os
import sys

# Add parent directory to path
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

FIREWALL_URL = "http://127.0.0.1:5000"

# Whitelist - IPs that should NEVER be blocked
WHITELIST = [
    '192.168.1.100',  # Example: Your own IP
    '10.0.0.1',       # Example: Gateway
    '127.0.0.1',      # Localhost
]

def is_whitelisted(ip):
    """Check if IP is in whitelist"""
    return ip in WHITELIST

def should_auto_block(alert):
    """
    Decide if an alert should trigger automatic blocking
    
    Criteria:
    - High threat level (CRITICAL or HIGH)
    - OR high abuse confidence (>= 75%)
    - AND not whitelisted
    """
    
    # Check whitelist first
    if is_whitelisted(alert['ip']):
        return False, "IP is whitelisted"
    
    # Check threat intelligence
    if alert.get('threat_intelligence'):
        ti = alert['threat_intelligence']
        abuse_score = ti['abuse_confidence']
        
        # Auto-block if abuse confidence >= 75%
        if abuse_score >= 75:
            return True, f"High abuse confidence: {abuse_score}%"
    
    # Check threat level
    threat_level = alert.get('threat_level', '')
    
    if '🔴 CRITICAL' in threat_level:
        return True, "Critical threat level"
    
    if '🟠 HIGH' in threat_level:
        # For HIGH, also check attack type
        if alert.get('attack_type') in ['Brute Force', 'Port Scan']:
            return True, f"High threat + {alert['attack_type']}"
    
    return False, "Does not meet auto-block criteria"

def block_ip(ip, reason, threat_level='Unknown', attack_type='Unknown'):
    """Block an IP via firewall API"""
    
    try:
        response = requests.post(
            f"{FIREWALL_URL}/block",
            json={
                'ip': ip,
                'reason': f"{attack_type} - {reason}",
                'threat_level': threat_level
            },
            timeout=5
        )
        
        if response.status_code == 200:
            data = response.json()
            return True, data
        else:
            return False, f"API error: {response.status_code}"
            
    except requests.exceptions.ConnectionError:
        return False, "Cannot connect to firewall API (is it running?)"
    except Exception as e:
        return False, f"Error: {e}"

def process_alerts_for_response(alerts):
    """
    Process alerts and take automated actions
    
    Returns: List of actions taken
    """
    
    print("\n" + "=" * 70)
    print("🤖 AUTOMATED RESPONSE ENGINE")
    print("=" * 70)
    print(f"\nProcessing {len(alerts)} alert(s) for automated response...\n")
    
    actions_taken = []
    
    for i, alert in enumerate(alerts, 1):
        print(f"Alert #{i}: {alert.get('attack_type', 'Unknown')} from {alert['ip']}")
        
        # Decide if should block
        should_block, reason = should_auto_block(alert)
        
        if should_block:
            print(f"  ⚡ DECISION: AUTO-BLOCK")
            print(f"  📋 Reason: {reason}")
            
            # Block the IP
            success, result = block_ip(
                ip=alert['ip'],
                reason=reason,
                threat_level=alert.get('threat_level', 'Unknown'),
                attack_type=alert.get('attack_type', 'Unknown')
            )
            
            if success:
                print(f"  ✅ BLOCKED: {alert['ip']}")
                action = {
                    'alert': alert,
                    'action': 'BLOCKED',
                    'reason': reason,
                    'result': result
                }
            else:
                print(f"  ❌ BLOCK FAILED: {result}")
                action = {
                    'alert': alert,
                    'action': 'BLOCK_FAILED',
                    'reason': reason,
                    'error': result
                }
        else:
            print(f"  ⏸️  DECISION: NO ACTION")
            print(f"  📋 Reason: {reason}")
            action = {
                'alert': alert,
                'action': 'NO_ACTION',
                'reason': reason
            }
        
        actions_taken.append(action)
        print()
    
    return actions_taken

def save_response_report(actions, output_file):
    """Save automated response report"""
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("=" * 70 + "\n")
        f.write("🤖 AUTOMATED RESPONSE REPORT\n")
        f.write("=" * 70 + "\n\n")
        
        # Summary
        blocked = sum(1 for a in actions if a['action'] == 'BLOCKED')
        no_action = sum(1 for a in actions if a['action'] == 'NO_ACTION')
        failed = sum(1 for a in actions if a['action'] == 'BLOCK_FAILED')
        
        f.write(f"Total Alerts Processed: {len(actions)}\n")
        f.write(f"  - Blocked: {blocked}\n")
        f.write(f"  - No Action: {no_action}\n")
        f.write(f"  - Failed: {failed}\n\n")
        
        f.write("=" * 70 + "\n\n")
        
        # Detailed actions
        for i, action in enumerate(actions, 1):
            alert = action['alert']
            f.write(f"ACTION #{i}\n")
            f.write(f"  IP: {alert['ip']}\n")
            f.write(f"  Attack Type: {alert.get('attack_type', 'Unknown')}\n")
            f.write(f"  Decision: {action['action']}\n")
            f.write(f"  Reason: {action['reason']}\n")
            
            if action['action'] == 'BLOCKED':
                f.write(f"  Status: ✅ Successfully blocked\n")
            elif action['action'] == 'BLOCK_FAILED':
                f.write(f"  Status: ❌ Block failed - {action.get('error', 'Unknown')}\n")
            else:
                f.write(f"  Status: ⏸️ No action taken\n")
            
            f.write("\n")
        
        f.write("=" * 70 + "\n")
    
    print(f"💾 Response report saved to {output_file}")

# Test function
if __name__ == "__main__":
    print("🧪 Testing Automated Response Engine\n")
    
    # Create test alerts
    test_alerts = [
        {
            'ip': '203.0.113.5',
            'attack_type': 'Port Scan',
            'threat_level': '🔴 CRITICAL',
            'threat_intelligence': {
                'abuse_confidence': 95,
                'total_reports': 5000
            }
        },
        {
            'ip': '192.168.1.50',
            'attack_type': 'Brute Force',
            'threat_level': '⚪ CLEAN',
            'threat_intelligence': {
                'abuse_confidence': 0,
                'total_reports': 0
            }
        },
        {
            'ip': '198.51.100.10',
            'attack_type': 'Port Scan',
            'threat_level': '🟠 HIGH',
            'threat_intelligence': {
                'abuse_confidence': 60,
                'total_reports': 100
            }
        }
    ]
    
    # Process alerts
    actions = process_alerts_for_response(test_alerts)
    
    # Save report
    save_response_report(actions, "logs/parsed/automated_response_report.txt")
    
    print("\n✅ Test complete!")
