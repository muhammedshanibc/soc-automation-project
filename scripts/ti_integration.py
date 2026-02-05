import requests # type: ignore
import time
import os
import sys

# Add parent directory to path
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

from configs.api_keys import ABUSEIPDB_API_KEY

def check_ip_reputation(ip_address):
    """
    Check IP reputation using AbuseIPDB
    
    Returns:
    - Dictionary with reputation data
    - None if error occurred
    """
    
    url = "https://api.abuseipdb.com/api/v2/check"
    
    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_API_KEY
    }
    
    params = {
        'ipAddress': ip_address,
        'maxAgeInDays': '90',
        'verbose': ''
    }
    
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        
        if response.status_code == 200:
            data = response.json()['data']
            
            return {
                'ip': data['ipAddress'],
                'abuse_confidence': data['abuseConfidenceScore'],
                'total_reports': data['totalReports'],
                'country': data.get('countryCode', 'Unknown'),
                'isp': data.get('isp', 'Unknown'),
                'is_whitelisted': data['isWhitelisted'],
                'is_public': data['isPublic']
            }
        
        elif response.status_code == 429:
            print(f"⚠️  Rate limit reached for IP: {ip_address}")
            return None
        
        else:
            print(f"⚠️  API Error {response.status_code} for IP: {ip_address}")
            return None
            
    except requests.exceptions.Timeout:
        print(f"⚠️  Timeout checking IP: {ip_address}")
        return None
    
    except Exception as e:
        print(f"⚠️  Error checking IP {ip_address}: {e}")
        return None

def categorize_threat_level(abuse_confidence):
    """Categorize threat level based on abuse confidence score"""
    
    if abuse_confidence >= 75:
        return "🔴 CRITICAL", "Known malicious actor"
    elif abuse_confidence >= 50:
        return "🟠 HIGH", "Highly suspicious"
    elif abuse_confidence >= 25:
        return "🟡 MEDIUM", "Suspicious activity reported"
    elif abuse_confidence > 0:
        return "🟢 LOW", "Minor reports"
    else:
        return "⚪ CLEAN", "No abuse reports"

def enrich_alerts_with_ti(alerts, alert_type="generic"):
    """
    Enrich alerts with threat intelligence data
    
    Parameters:
    - alerts: List of alert dictionaries
    - alert_type: Type of alert (brute_force, port_scan, etc.)
    
    Returns:
    - Enriched alerts with TI data
    """
    
    enriched_alerts = []
    
    print(f"\n🔍 Enriching {len(alerts)} {alert_type} alerts with Threat Intelligence...")
    print("=" * 70)
    
    for i, alert in enumerate(alerts, 1):
        # Get IP from alert (different key names for different alert types)
        if 'ip' in alert:
            ip = alert['ip']
        elif 'attacker_ip' in alert:
            ip = alert['attacker_ip']
        elif 'scanner_ip' in alert:
            ip = alert['scanner_ip']
        else:
            print(f"⚠️  Alert #{i}: No IP address found")
            enriched_alerts.append(alert)
            continue
        
        print(f"\\n📡 Alert #{i}: Checking IP {ip}...")
        
        # Check IP reputation
        ti_data = check_ip_reputation(ip)
        
        if ti_data:
            threat_level, threat_desc = categorize_threat_level(ti_data['abuse_confidence'])
            
            # Add TI data to alert
            alert['threat_intelligence'] = ti_data
            alert['threat_level'] = threat_level
            alert['threat_description'] = threat_desc
            
            print(f"   Abuse Confidence: {ti_data['abuse_confidence']}%")
            print(f"   Threat Level: {threat_level}")
            print(f"   Country: {ti_data['country']}")
            print(f"   Total Reports: {ti_data['total_reports']}")
        else:
            alert['threat_intelligence'] = None
            alert['threat_level'] = "⚪ UNKNOWN"
            alert['threat_description'] = "Unable to retrieve TI data"
        
        enriched_alerts.append(alert)
        
        # Rate limiting: Sleep between requests (free tier limit)
        if i < len(alerts):
            time.sleep(1)  # Wait 1 second between requests
    
    print("\n" + "=" * 70)
    print(f"✅ Enrichment complete!\n")
    
    return enriched_alerts

def save_enriched_alerts(alerts, output_file, alert_type):
    """Save enriched alerts to file"""
    
    with open(output_file, "w", encoding='utf-8') as file:
        file.write("=" * 70 + "\n")
        file.write(f"🔒 {alert_type.upper()} ALERTS - THREAT INTELLIGENCE ENRICHED\n")
        file.write("=" * 70 + "\n\n")
        
        for i, alert in enumerate(alerts, 1):
            file.write(f"ALERT #{i}\n")
            file.write("-" * 70 + "\n")
            
            # Basic alert info
            for key, value in alert.items():
                if key not in ['threat_intelligence', 'threat_level', 'threat_description']:
                    file.write(f"  {key.replace('_', ' ').title()}: {value}\\n")
            
            # Threat Intelligence section
            if alert.get('threat_intelligence'):
                ti = alert['threat_intelligence']
                file.write(f"\n  🌐 THREAT INTELLIGENCE:\n")
                file.write(f"     Threat Level: {alert['threat_level']}\n")
                file.write(f"     Description: {alert['threat_description']}\n")
                file.write(f"     Abuse Confidence: {ti['abuse_confidence']}%\n")
                file.write(f"     Total Reports: {ti['total_reports']}\n")
                file.write(f"     Country: {ti['country']}\n")
                file.write(f"     ISP: {ti['isp']}\n")
            else:
                file.write(f"\n  🌐 THREAT INTELLIGENCE: {alert['threat_level']}\n")
            
            file.write("\n" + "=" * 70 + "\n\n")
    
    print(f"💾 Enriched alerts saved to {output_file}")

# Test function
if __name__ == "__main__":
    print("🧪 Testing Threat Intelligence Integration\n")
    
    # Test with sample IPs
    test_ips = [
        "118.25.6.39",      # Known malicious
        "8.8.8.8",          # Google DNS (clean)
        "192.168.1.50"      # Private IP
    ]
    
    for ip in test_ips:
        print(f"\n{'='*70}")
        print(f"Testing IP: {ip}")
        print('='*70)
        
        ti_data = check_ip_reputation(ip)
        
        if ti_data:
            threat_level, threat_desc = categorize_threat_level(ti_data['abuse_confidence'])
            print(f"Abuse Confidence: {ti_data['abuse_confidence']}%")
            print(f"Threat Level: {threat_level}")
            print(f"Description: {threat_desc}")
            print(f"Country: {ti_data['country']}")
            print(f"Total Reports: {ti_data['total_reports']}")
        
        time.sleep(2)  # Rate limiting
    
    print("\n✅ TI Integration module ready!")