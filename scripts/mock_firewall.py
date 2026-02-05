from flask import Flask, request, jsonify
from datetime import datetime
import json
import os

app = Flask(__name__)

# Storage for blocked IPs (simulated firewall rules)
blocked_ips = []
action_log = []

# File to persist data
BLOCKED_IPS_FILE = "logs/parsed/blocked_ips.json"
ACTION_LOG_FILE = "logs/parsed/firewall_actions.log"

def load_data():
    """Load existing blocked IPs"""
    global blocked_ips, action_log
    
    if os.path.exists(BLOCKED_IPS_FILE):
        with open(BLOCKED_IPS_FILE, 'r') as f:
            blocked_ips = json.load(f)
    
    if os.path.exists(ACTION_LOG_FILE):
        with open(ACTION_LOG_FILE, 'r') as f:
            action_log = f.readlines()

def save_blocked_ips():
    """Save blocked IPs to file"""
    with open(BLOCKED_IPS_FILE, 'w') as f:
        json.dump(blocked_ips, f, indent=2)

def log_action(action):
    """Log firewall action"""
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    log_entry = f"[{timestamp}] {action}\\n"
    
    with open(ACTION_LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(log_entry)
    
    action_log.append(log_entry)

@app.route('/')
def home():
    """Home page"""
    return jsonify({
        'message': 'Mock Firewall API',
        'endpoints': {
            '/block': 'Block an IP (POST)',
            '/unblock': 'Unblock an IP (POST)',
            '/list': 'List blocked IPs (GET)',
            '/status': 'Check if IP is blocked (GET)'
        }
    })

@app.route('/block', methods=['POST'])
def block_ip():
    """Block an IP address"""
    data = request.get_json()
    
    if not data or 'ip' not in data:
        return jsonify({'error': 'IP address required'}), 400
    
    ip = data['ip']
    reason = data.get('reason', 'Unknown')
    threat_level = data.get('threat_level', 'Unknown')
    
    # Check if already blocked
    if any(rule['ip'] == ip for rule in blocked_ips):
        return jsonify({
            'status': 'already_blocked',
            'message': f'IP {ip} is already blocked'
        }), 200
    
    # Add to blocked list
    rule = {
        'ip': ip,
        'reason': reason,
        'threat_level': threat_level,
        'blocked_at': datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    }
    
    blocked_ips.append(rule)
    save_blocked_ips()
    
    # Log action
    log_action(f"BLOCKED IP: {ip} | Reason: {reason} | Threat: {threat_level}")
    
    return jsonify({
        'status': 'success',
        'message': f'IP {ip} has been blocked',
        'rule': rule
    }), 200

@app.route('/unblock', methods=['POST'])
def unblock_ip():
    """Unblock an IP address"""
    data = request.get_json()
    
    if not data or 'ip' not in data:
        return jsonify({'error': 'IP address required'}), 400
    
    ip = data['ip']
    
    # Find and remove
    global blocked_ips
    original_count = len(blocked_ips)
    blocked_ips = [rule for rule in blocked_ips if rule['ip'] != ip]
    
    if len(blocked_ips) == original_count:
        return jsonify({
            'status': 'not_found',
            'message': f'IP {ip} was not blocked'
        }), 404
    
    save_blocked_ips()
    log_action(f"UNBLOCKED IP: {ip}")
    
    return jsonify({
        'status': 'success',
        'message': f'IP {ip} has been unblocked'
    }), 200

@app.route('/list', methods=['GET'])
def list_blocked():
    """List all blocked IPs"""
    return jsonify({
        'total_blocked': len(blocked_ips),
        'blocked_ips': blocked_ips
    }), 200

@app.route('/status', methods=['GET'])
def check_status():
    """Check if an IP is blocked"""
    ip = request.args.get('ip')
    
    if not ip:
        return jsonify({'error': 'IP parameter required'}), 400
    
    blocked = any(rule['ip'] == ip for rule in blocked_ips)
    
    if blocked:
        rule = next(rule for rule in blocked_ips if rule['ip'] == ip)
        return jsonify({
            'ip': ip,
            'is_blocked': True,
            'rule': rule
        }), 200
    else:
        return jsonify({
            'ip': ip,
            'is_blocked': False
        }), 200

if __name__ == '__main__':
    # Load existing data
    load_data()
    
    print("=" * 70)
    print("🔥 MOCK FIREWALL API STARTING")
    print("=" * 70)
    print(f"Loaded {len(blocked_ips)} blocked IPs")
    print("API running on: http://127.0.0.1:5000")
    print("=" * 70)
    print()
    
    # Run server
    app.run(debug=True, port=5000)