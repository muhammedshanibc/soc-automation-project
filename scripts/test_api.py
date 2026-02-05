import requests # type: ignore
import sys
sys.path.append('configs')
from api_keys import ABUSEIPDB_API_KEY # type: ignore

def test_abuseipdb_api():
    """Test if AbuseIPDB API is working"""
    
    print("🔍 Testing AbuseIPDB API connection...\n")
    
    # Test with a known malicious IP (this is a test IP from AbuseIPDB docs)
    test_ip = "118.25.6.39"
    
    url = "https://api.abuseipdb.com/api/v2/check"
    
    headers = {
        'Accept': 'application/json',
        'Key': ABUSEIPDB_API_KEY
    }
    
    params = {
        'ipAddress': test_ip,
        'maxAgeInDays': '90'
    }
    
    try:
        print(f"📡 Checking IP: {test_ip}")
        response = requests.get(url, headers=headers, params=params)
        
        if response.status_code == 200:
            data = response.json()
            
            print("✅ API Connection Successful!\n")
            print("=" * 70)
            print("📊 API RESPONSE:")
            print("=" * 70)
            print(f"IP Address: {data['data']['ipAddress']}")
            print(f"Abuse Confidence: {data['data']['abuseConfidenceScore']}%")
            print(f"Total Reports: {data['data']['totalReports']}")
            print(f"Country: {data['data']['countryCode']}")
            print(f"ISP: {data['data']['isp']}")
            print(f"Is Public: {data['data']['isPublic']}")
            print(f"Is Whitelisted: {data['data']['isWhitelisted']}")
            print("=" * 70)
            
            return True
        else:
            print(f"❌ API Error: {response.status_code}")
            print(f"Response: {response.text}")
            return False
            
    except Exception as e:
        print(f"❌ Connection Error: {e}")
        return False

if __name__ == "__main__":
    success = test_abuseipdb_api()
    
    if success:
        print("\n✅ API is ready to use!")
    else:
        print("\n❌ API setup failed. Check your API key!")