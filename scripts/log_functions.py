import re

def extract_ip(log_line):
    """Extract IP address from log line"""
    match = re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', log_line)
    return match.group() if match else None

def is_failed_login(log_line):
    """Check if log line is a failed login"""
    return "failed_login" in log_line

def parse_log_line(log_line):
    """Parse log line into dictionary"""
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

# Test the functions
if __name__ == "__main__":
    test_line = "2025-01-26 10:30:45 192.168.1.50 failed_login admin"
    
    print(f"IP: {extract_ip(test_line)}")
    print(f"Is failed login: {is_failed_login(test_line)}")
    print(f"Parsed: {parse_log_line(test_line)}")