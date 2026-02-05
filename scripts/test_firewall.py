import requests
import json

FIREWALL_URL = "http://127.0.0.1:5000"

def test_firewall():
    """Test mock firewall API"""
    
    print("🧪 Testing Mock Firewall API\\n")
    
    # Test 1: Block an IP
    print("=" * 70)
    print("Test 1: Block IP")
    print("=" * 70)
    
    response = requests.post(f"{FIREWALL_URL}/block", json={
        'ip': '203.0.113.5',
        'reason': 'Port Scan Attack',
        'threat_level': '🔴 CRITICAL'
    })
    
    print(f"Status: {response.status_code}")
    print(f"Response: {json.dumps(response.json(), indent=2)}")
    print()
    
    # Test 2: Check if blocked
    print("=" * 70)
    print("Test 2: Check IP Status")
    print("=" * 70)
    
    response = requests.get(f"{FIREWALL_URL}/status", params={'ip': '203.0.113.5'})
    print(f"Response: {json.dumps(response.json(), indent=2)}")
    print()
    
    # Test 3: List all blocked IPs
    print("=" * 70)
    print("Test 3: List Blocked IPs")
    print("=" * 70)
    
    response = requests.get(f"{FIREWALL_URL}/list")
    print(f"Response: {json.dumps(response.json(), indent=2)}")
    print()
    
    # Test 4: Try to block same IP again
    print("=" * 70)
    print("Test 4: Try Blocking Same IP Again")
    print("=" * 70)
    
    response = requests.post(f"{FIREWALL_URL}/block", json={
        'ip': '203.0.113.5',
        'reason': 'Brute Force',
        'threat_level': '🟠 HIGH'
    })
    
    print(f"Response: {json.dumps(response.json(), indent=2)}")
    print()
    
    # Test 5: Unblock IP
    print("=" * 70)
    print("Test 5: Unblock IP")
    print("=" * 70)
    
    response = requests.post(f"{FIREWALL_URL}/unblock", json={
        'ip': '203.0.113.5'
    })
    
    print(f"Response: {json.dumps(response.json(), indent=2)}")
    print()
    
    print("✅ All tests complete!")

if __name__ == "__main__":
    test_firewall()