# 🔒 Security Automation Tools with Python - SOC Project

## 📋 Project Overview

A comprehensive Security Operations Center (SOC) automation system built with Python that detects, analyzes, and responds to security threats in real-time.

**Project Type:** Cybersecurity Automation  
**Tech Stack:** Python, Flask, RESTful APIs, Threat Intelligence Integration  
**Duration:** 6 weeks  

---

## 🎯 Features

### 1. Multi-Format Log Parser
- Parses authentication logs (failed/successful logins)
- Parses firewall logs (ALLOW/DENY rules, port scanning)
- Parses web server logs (HTTP requests, status codes)
- Outputs structured data in JSON and CSV formats

### 2. Rule-Based Threat Detection
- **Brute Force Detection:** Identifies multiple failed login attempts within time windows
- **Port Scan Detection:** Detects reconnaissance activities across multiple ports
- **Unauthorized Access Detection:** Flags suspicious access to restricted resources

### 3. Threat Intelligence Integration
- Integrates with AbuseIPDB API for real-time IP reputation checks
- Enriches alerts with abuse confidence scores, geographic data, and ISP information
- Categorizes threats into CRITICAL, HIGH, MEDIUM, LOW, and CLEAN levels

### 4. Automated Response System
- Mock firewall API for simulating automated blocking
- Smart decision engine with configurable thresholds
- Whitelist protection for critical IPs
- Comprehensive action logging and audit trails

### 5. Comprehensive Reporting
- JSON reports with full detection and threat intelligence data
- Text-based executive summaries for management
- Automated response reports with blocking decisions
- Action logs for compliance and auditing

---

## 🏗️ Architecture
```
┌─────────────────────────────────────────────────────────────┐
│                    RAW SECURITY LOGS                        │
│  (auth.log, firewall.log, nginx.log)                       │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│              LOG PARSING ENGINE                             │
│  • Regex-based field extraction                             │
│  • Multi-format support                                     │
│  • Structured data output (JSON/CSV)                        │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│           RULE-BASED DETECTION ENGINE                       │
│  • Brute Force Detector (sliding time window)               │
│  • Port Scan Detector (unique port tracking)                │
│  • Unauthorized Access Detector (status code analysis)      │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│        THREAT INTELLIGENCE ENRICHMENT                       │
│  • AbuseIPDB API integration                                │
│  • IP reputation scoring                                    │
│  • Geographic and ISP attribution                           │
│  • Threat level categorization                              │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│          AUTOMATED RESPONSE ENGINE                          │
│  • Decision logic (abuse threshold >= 75%)                  │
│  • Whitelist protection                                     │
│  • Mock firewall API integration                            │
│  • Comprehensive action logging                             │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│              REPORTING & ANALYTICS                          │
│  • JSON reports • Executive summaries                       │
│  • Action logs  • Visual dashboards                         │
└─────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure
```
security-automation-project/
│
├── configs/
│   └── api_keys.py              # API configuration
│
├── logs/
│   ├── raw/                     # Input: Raw log files
│   │   ├── auth.log
│   │   ├── firewall.log
│   │   └── nginx.log
│   │
│   └── parsed/                  # Output: Parsed data & reports
│       ├── auth_parsed.json
│       ├── auth_parsed.csv
│       ├── blocked_ips.json
│       ├── firewall_actions.log
│       ├── automated_response_report.txt
│       ├── complete_soc_report.json
│       └── executive_summary.txt
│
├── scripts/
│   ├── log_parser.py                      # Basic log parser
│   ├── log_parser_enhanced.py             # Parser with statistics
│   ├── multi_log_parser.py                # Multi-format parser
│   ├── brute_force_detector.py            # Brute force detection
│   ├── port_scan_detector.py              # Port scan detection
│   ├── unauthorized_access_detector.py    # Unauthorized access detection
│   ├── rule_engine.py                     # Combined detection rules
│   ├── test_api.py                        # Test AbuseIPDB connection
│   ├── ti_integration.py                  # Threat intelligence module
│   ├── brute_force_detector_with_ti.py    # Detection + TI
│   ├── unified_detection_engine.py        # All detectors + TI
│   ├── mock_firewall.py                   # Mock firewall API
│   ├── test_firewall.py                   # Firewall API tests
│   ├── response_engine.py                 # Automated response logic
│   └── complete_soc_system.py             # Full SOC pipeline
│
└── README.md                    # This file
```

---

## 🚀 Quick Start

### Prerequisites

- Python 3.10 or higher
- pip (Python package manager)
- AbuseIPDB API key (free tier)

### Installation

1. **Clone the repository** (or create project folder)
```bash
mkdir security-automation-project
cd security-automation-project
```

2. **Create virtual environment**
```bash
python -m venv venv
```

3. **Activate virtual environment**

Windows:
```bash
venv\\Scripts\\activate
```

Mac/Linux:
```bash
source venv/bin/activate
```

4. **Install dependencies**
```bash
pip install requests pandas flask
```

5. **Configure API Key**

Create `configs/api_keys.py`:
```python
ABUSEIPDB_API_KEY = "your_api_key_here"
```

Get your free API key from: https://www.abuseipdb.com/

---

## 📖 Usage

### Running Individual Components

#### 1. Log Parsing
```bash
python scripts/log_parser.py
```
Parses `logs/raw/auth.log` and outputs JSON/CSV.

#### 2. Threat Detection
```bash
python scripts/brute_force_detector.py
python scripts/port_scan_detector.py
python scripts/unauthorized_access_detector.py
```

#### 3. Unified Detection with TI
```bash
python scripts/unified_detection_engine.py
```

### Running Complete SOC System

**Terminal 1 - Start Mock Firewall:**
```bash
python scripts/mock_firewall.py
```
Keep this running in the background.

**Terminal 2 - Run SOC System:**
```bash
python scripts/complete_soc_system.py
```

This will:
1. Detect all threats from log files
2. Enrich with threat intelligence
3. Make automated blocking decisions
4. Generate comprehensive reports

---

## 📊 Detection Rules

### Brute Force Attack
- **Threshold:** 5 failed login attempts
- **Time Window:** 5 minutes (300 seconds)
- **Logic:** Sliding time window analysis
- **Action:** Alert + auto-block if abuse score >= 75%

### Port Scanning
- **Threshold:** 4 unique ports accessed
- **Time Window:** 60 seconds
- **Logic:** Unique port tracking per IP
- **Action:** Alert + auto-block if HIGH threat + Port Scan

### Unauthorized Access
- **Threshold:** 3 unauthorized attempts
- **Status Codes:** 401, 403, 404
- **Suspicious Paths:** /admin, /config, /../etc/passwd, /wp-admin
- **Action:** Alert + manual review

---

## 🌐 Threat Intelligence

### AbuseIPDB Integration

- **API Endpoint:** https://api.abuseipdb.com/api/v2/check
- **Rate Limit:** 1000 requests/day (free tier)
- **Data Retrieved:**
  - Abuse confidence score (0-100%)
  - Total reports count
  - Country code
  - ISP information
  - Whitelist status

### Threat Categorization

| Abuse Score | Threat Level | Action |
|-------------|-------------|---------|
| 75-100% | 🔴 CRITICAL | Auto-block |
| 50-74% | 🟠 HIGH | Auto-block if dangerous attack type |
| 25-49% | 🟡 MEDIUM | Alert only |
| 1-24% | 🟢 LOW | Alert only |
| 0% | ⚪ CLEAN | No action |

---

## 🤖 Automated Response

### Auto-Block Criteria

IP will be **automatically blocked** if:
1. Abuse confidence score >= 75%, OR
2. Threat level = CRITICAL, OR
3. Threat level = HIGH + (Brute Force OR Port Scan)

**AND**
- IP is NOT in whitelist

### Whitelist

Protected IPs (never blocked):
```python
WHITELIST = [
    '192.168.1.100',  # Internal servers
    '10.0.0.1',       # Gateway
    '127.0.0.1'       # Localhost
]
```

### Safety Features

- Whitelist protection
- Duplicate block prevention
- Comprehensive action logging
- Mock firewall (safe testing)

---

## 📈 Output Reports

### 1. Complete SOC Report (JSON)
`logs/parsed/complete_soc_report.json`
- Full detection data
- Threat intelligence enrichment
- Structured for programmatic access

### 2. Automated Response Report (TXT)
`logs/parsed/automated_response_report.txt`
- Total alerts processed
- Blocking decisions
- Detailed actions taken

### 3. Executive Summary (TXT)
`logs/parsed/executive_summary.txt`
- High-level overview
- Detection summary
- Threat level distribution
- Top threats
- Management-ready format

### 4. Blocked IPs (JSON)
`logs/parsed/blocked_ips.json`
- Currently blocked IPs
- Block reasons
- Threat levels
- Timestamps

### 5. Firewall Action Log
`logs/parsed/firewall_actions.log`
- Chronological action log
- Block/unblock events
- Audit trail

---

## 🧪 Testing

### Test Individual Components
```bash
# Test API connection
python scripts/test_api.py

# Test firewall API
python scripts/test_firewall.py
```

### Sample Log Data

The project includes sample logs for testing:
- Authentication logs with brute force patterns
- Firewall logs with port scanning activity
- Web server logs with unauthorized access attempts

---

## 🔧 Technologies Used

| Technology | Purpose |
|------------|---------|
| **Python 3.10+** | Core programming language |
| **Regular Expressions** | Log parsing and pattern matching |
| **Pandas** | Data manipulation and CSV export |
| **Requests** | HTTP API integration |
| **Flask** | Mock firewall API server |
| **JSON** | Structured data storage |
| **AbuseIPDB API** | Threat intelligence |
| **datetime** | Time-based analysis |
| **collections.defaultdict** | Efficient data grouping |

---

## 📚 Key Concepts Demonstrated

### Python Programming
- File I/O operations
- Regular expressions
- Data structures (lists, dictionaries, sets)
- Functions and modules
- Error handling (try/except)
- API integration

### Security Concepts
- Log analysis and parsing
- Signature-based detection
- Time-window analysis
- Threat intelligence enrichment
- Automated incident response
- Security operations workflows

### Software Engineering
- Modular code architecture
- RESTful API design
- Configuration management
- Logging and monitoring
- Documentation

---

## 🎓 Learning Outcomes

By completing this project, you will understand:

1. **SOC Operations**
   - How security teams detect threats
   - Role of log analysis in cybersecurity
   - Threat intelligence integration
   - Incident response workflows

2. **Python for Security**
   - Regex for log parsing
   - API integration techniques
   - Data processing and analysis
   - Automation scripting

3. **Detection Engineering**
   - Writing detection rules
   - Time-based analysis
   - False positive reduction
   - Alert prioritization

4. **Automation**
   - Decision logic implementation
   - API-driven automation
   - Safety controls
   - Audit logging

---

## 🚧 Limitations & Future Enhancements

### Current Limitations
- Mock firewall (not real blocking)
- Single-threaded processing
- In-memory data storage
- Basic detection rules

### Future Enhancements
- [ ] Machine learning-based anomaly detection
- [ ] Real firewall integration (iptables, pfSense)
- [ ] Database backend (PostgreSQL, MongoDB)
- [ ] Web-based dashboard (React/Vue)
- [ ] Real-time log streaming (websockets)
- [ ] Alert notification system (email, Slack, PagerDuty)
- [ ] Multi-threading for parallel processing
- [ ] Advanced correlation rules
- [ ] SIEM integration
- [ ] Docker containerization

---

## 📝 License

This project is for educational purposes.

---

## 👤 Author

**Your Name**  
SOC Automation Project - TCS Interview Preparation

---

## 🙏 Acknowledgments

- AbuseIPDB for threat intelligence data
- Python community for excellent libraries
- SOC best practices from industry standards

---

## 📞 Support

For questions or issues:
1. Review the documentation above
2. Check log files in `logs/parsed/`
3. Verify API key configuration
4. Ensure virtual environment is activated

---

**Last Updated:** January 2025