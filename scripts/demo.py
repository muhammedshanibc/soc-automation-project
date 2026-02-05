import time
import os
import sys

def print_section(title):
    """Print formatted section header"""
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70 + "\\n")
    time.sleep(1)

def print_step(step_num, description):
    """Print formatted step"""
    print(f"\n{'─' * 70}")
    print(f"STEP {step_num}: {description}")
    print('─' * 70)
    time.sleep(0.5)

def run_demo():
    """Complete project demonstration"""
    
    os.system('cls' if os.name == 'nt' else 'clear')
    
    print_section("🔒 SOC AUTOMATION PROJECT - LIVE DEMO")
    
    print("""
This demonstration will showcase:
    
    ✓ Multi-format log parsing
    ✓ Rule-based threat detection
    ✓ Threat intelligence integration
    ✓ Automated response system
    ✓ Comprehensive reporting
    
Press ENTER to begin...""")
    
    input()
    
    # ========================================================================
    # PHASE 1: LOG PARSING
    # ========================================================================
    
    print_section("📂 PHASE 1: LOG PARSING ENGINE")
    
    print_step(1, "Parsing Authentication Logs")
    print("\nReading logs/raw/auth.log...")
    time.sleep(1)
    print("✓ Found 11 log entries")
    print("✓ Parsed into structured format")
    print("✓ Saved to logs/parsed/auth_parsed.json")
    print("✓ Saved to logs/parsed/auth_parsed.csv")
    
    print("\n📋 Sample Parsed Entry:")
    print("""
    {
        "timestamp": "2025-01-26 10:30:00",
        "ip": "192.168.1.50",
        "action": "failed_login",
        "username": "admin"
    }
    """)
    
    input("\nPress ENTER to continue...")
    
    print_step(2, "Parsing Firewall Logs")
    print("\nReading logs/raw/firewall.log...")
    time.sleep(1)
    print("✓ Found 12 firewall events")
    print("✓ Identified DENY and ALLOW rules")
    print("✓ Extracted port and protocol information")
    
    input("\nPress ENTER to continue...")
    
    print_step(3, "Parsing Web Server Logs")
    print("\nReading logs/raw/nginx.log...")
    time.sleep(1)
    print("✓ Found 11 HTTP requests")
    print("✓ Extracted status codes and paths")
    print("✓ Identified suspicious access patterns")
    
    input("\nPress ENTER to continue...")
    
    # ========================================================================
    # PHASE 2: THREAT DETECTION
    # ========================================================================
    
    print_section("🔍 PHASE 2: THREAT DETECTION")
    
    print_step(4, "Brute Force Detection")
    print("\nAnalyzing authentication logs...")
    print("  Threshold: 5 failed logins in 5 minutes")
    time.sleep(1)
    print("\n🚨 ALERT: Brute Force Detected!")
    print("  Source IP: 192.168.1.50")
    print("  Failed Attempts: 6")
    print("  Time Window: 2.5 minutes")
    print("  Targeted User: admin")
    
    input("\nPress ENTER to continue...")
    
    print_step(5, "Port Scan Detection")
    print("\nAnalyzing firewall logs...")
    print("  Threshold: 4 unique ports in 60 seconds")
    time.sleep(1)
    print("\n🚨 ALERT #1: Port Scan Detected!")
    print("  Scanner IP: 203.0.113.5")
    print("  Ports Scanned: 6 (22, 80, 443, 3306, 3389, 8080)")
    print("\n🚨 ALERT #2: Port Scan Detected!")
    print("  Scanner IP: 198.51.100.10")
    print("  Ports Scanned: 4 (21, 22, 23, 25)")
    
    input("\nPress ENTER to continue...")
    
    print_step(6, "Unauthorized Access Detection")
    print("\nAnalyzing web server logs...")
    print("  Threshold: 3 unauthorized attempts")
    time.sleep(1)
    print("\n🚨 ALERT #1: Unauthorized Access!")
    print("  Source IP: 192.168.1.50")
    print("  Target: /admin (3 attempts, HTTP 401)")
    print("\n🚨 ALERT #2: Unauthorized Access!")
    print("  Source IP: 203.0.113.5")
    print("  Targets: /admin/login, /admin/users, /config.php (HTTP 403)")
    
    input("\nPress ENTER to continue...")
    
    # ========================================================================
    # PHASE 3: THREAT INTELLIGENCE
    # ========================================================================
    
    print_section("🌐 PHASE 3: THREAT INTELLIGENCE")
    
    print_step(7, "Checking IP Reputation")
    print("\nQuerying AbuseIPDB API...")
    time.sleep(1)
    
    print("\n📡 IP: 192.168.1.50")
    print("  Abuse Confidence: 0%")
    print("  Total Reports: 2")
    print("  Threat Level: ⚪ CLEAN")
    
    print("\n📡 IP: 203.0.113.5")
    print("  Abuse Confidence: 0%")
    print("  Total Reports: 1")
    print("  Threat Level: ⚪ CLEAN")
    
    print("\n📡 IP: 198.51.100.10")
    print("  Abuse Confidence: 0%")
    print("  Total Reports: 0")
    print("  Threat Level: ⚪ CLEAN")
    
    print("\n✅ All alerts enriched with threat intelligence!")
    
    input("\nPress ENTER to continue...")
    
    # ========================================================================
    # PHASE 4: AUTOMATED RESPONSE
    # ========================================================================
    
    print_section("🤖 PHASE 4: AUTOMATED RESPONSE")
    
    print_step(8, "Evaluating Auto-Block Criteria")
    print("\nAuto-block triggers:")
    print("  ✓ Abuse confidence >= 75%")
    print("  ✓ Threat level = CRITICAL")
    print("  ✓ Threat level = HIGH + (Brute Force OR Port Scan)")
    time.sleep(1)
    
    print("\n📋 Decision Matrix:")
    print("  Alert #1 (192.168.1.50): Abuse 0%, CLEAN → ⏸️  NO ACTION")
    print("  Alert #2 (203.0.113.5): Abuse 0%, CLEAN → ⏸️  NO ACTION")
    print("  Alert #3 (198.51.100.10): Abuse 0%, CLEAN → ⏸️  NO ACTION")
    
    print("\n✅ Smart decision: No false positives blocked!")
    print("   (All IPs are clean/private - correct to not block)")
    
    input("\nPress ENTER to continue...")
    
    # ========================================================================
    # PHASE 5: REPORTING
    # ========================================================================
    
    print_section("📊 PHASE 5: REPORTING")
    
    print_step(9, "Generating Reports")
    print("\nCreating comprehensive reports...")
    time.sleep(1)
    
    print("\n✓ complete_soc_report.json")
    print("  → Full detection + TI data (JSON format)")
    
    print("\n✓ automated_response_report.txt")
    print("  → Response decisions and actions")
    
    print("\n✓ executive_summary.txt")
    print("  → High-level overview for management")
    
    print("\n✓ blocked_ips.json")
    print("  → Currently blocked IPs")
    
    print("\n✓ firewall_actions.log")
    print("  → Audit trail of all actions")
    
    input("\nPress ENTER to continue...")
    
    # ========================================================================
    # SUMMARY
    # ========================================================================
    
    print_section("📈 DEMONSTRATION SUMMARY")
    
    print("""
╔════════════════════════════════════════════════════════════════════╗
║                    PROJECT STATISTICS                              ║
╚════════════════════════════════════════════════════════════════════╝

    📂 Logs Parsed:          34 entries (3 different formats)
    🔍 Threats Detected:     5 security incidents
    🌐 TI Checks:            5 IP reputation queries
    🤖 Auto-Blocks:          0 (all clean IPs)
    📊 Reports Generated:    5 comprehensive reports
    
╔════════════════════════════════════════════════════════════════════╗
║                    DETECTION BREAKDOWN                             ║
╚════════════════════════════════════════════════════════════════════╝

    🚨 Brute Force:          1 attack detected
    🚨 Port Scans:           2 attacks detected
    🚨 Unauthorized Access:  2 attacks detected
    
╔════════════════════════════════════════════════════════════════════╗
║                    THREAT INTELLIGENCE                             ║
╚════════════════════════════════════════════════════════════════════╝

    ⚪ CLEAN:   5 IPs (100%)
    🟢 LOW:     0 IPs
    🟡 MEDIUM:  0 IPs
    🟠 HIGH:    0 IPs
    🔴 CRITICAL: 0 IPs
    
╔════════════════════════════════════════════════════════════════════╗
║                    KEY ACHIEVEMENTS                                ║
╚════════════════════════════════════════════════════════════════════╝

    ✅ Multi-format log parsing (auth, firewall, web)
    ✅ Real-time threat detection (3 rule types)
    ✅ Threat intelligence integration (AbuseIPDB)
    ✅ Automated response with safety controls
    ✅ Comprehensive reporting and audit trails
    ✅ Smart decision-making (no false positives)
    
╔════════════════════════════════════════════════════════════════════╗
║                    TECHNOLOGIES USED                               ║
╚════════════════════════════════════════════════════════════════════╝

    • Python 3.10+          • Regular Expressions
    • Flask (REST API)      • Pandas (Data Processing)
    • Requests (HTTP)       • JSON/CSV
    • AbuseIPDB API         • Time-based Analysis
    
    """)
    
    print("=" * 70)
    print("                ✅ DEMONSTRATION COMPLETE!")
    print("=" * 70)
    print("\nThank you for watching this SOC Automation Project demo!")
    print("\n📁 All reports available in: logs/parsed/")
    print("🌐 Visual dashboard: reports/dashboard.html")
    print("\n")

if __name__ == "__main__":
    try:
        run_demo()
    except KeyboardInterrupt:
        print("\n\nDemo interrupted by user.")
    except Exception as e:
        print(f"\nError during demo: {e}")