# castle_defense.py

import time
import os
from firewall import Firewall

# --- Configuration ---
LOG_FILE = "/var/log/auth.log"  # Default for Debian/Ubuntu based systems

# --- Log Monitoring ---

def monitor_log_file(log_file, firewall, last_logs):
    """Monitors a log file for new entries."""
    try:
        with open(log_file, 'r') as f:
            print(f"Successfully opened log file: {log_file}")
            f.seek(0, 2)  # Go to the end of the file
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.1)  # Sleep briefly
                    continue
                
                line = line.strip()
                threats_from_line = firewall.analyze_log_entry(line)
                if threats_from_line:
                    firewall.threats.extend(threats_from_line)
                
                last_logs.append(line)
                while len(last_logs) > 10:
                    last_logs.pop(0)

                redraw_screen(firewall, last_logs)

    except FileNotFoundError:
        print(f"❌ ERROR: Log file not found at '{log_file}'.")
        print("Please ensure the path is correct and the file is readable.")
    except PermissionError:
        print(f"❌ ERROR: Permission denied for '{log_file}'.")
        print("Please run the script with 'sudo' to access system log files.")
    except Exception as e:
        print(f"\nAn unexpected error occurred: {e}")

# --- UI and Main Loop ---

def redraw_screen(firewall, last_logs):
    """Clears the console and redraws the UI."""
    os.system('clear')
    print("="*80)
    print("🛡️  CASTLE DEFENSE - LIVE MONITORING MODE  🛡️")
    print("="*80)

    # SOAR Status
    print("\n--- [SOAR] ACTIVE RESPONSE ---")
    if firewall.dynamic_rules:
        for rule in firewall.dynamic_rules:
            remaining = int(rule.created_at + rule.duration - time.time())
            print(f"  - {rule.description} ({remaining}s left)")
    else:
        print("  - No automated blocks are active.")
    
    print("\n--- [SIEM] DETECTED THREATS ---")
    if firewall.threats:
        severity_order = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        sorted_threats = sorted(firewall.threats, key=lambda t: severity_order.get(t.severity, 0), reverse=True)
        for threat in sorted_threats[:10]: # Display last 10 threats
            print(f"  - {threat}")
    else:
        print("  All clear. Monitoring...")

    print("\n--- LIVE SECURITY EVENT LOG ---")
    for log in last_logs:
        print(f"  {log}")
        
    print("\n" + "="*80)
    print(f"Monitoring {LOG_FILE}... Press Ctrl+C to exit.")

def main():
    """Main function to run the real-time monitoring."""
    firewall = Firewall("rules.txt")
    firewall.threats = [] # Add a list to hold threats
    
    total_rules = len(firewall.static_rules) + len(firewall.correlation_rules)
    print(f"Loaded {total_rules} rules. Starting SIEM & SOAR in live mode...")
    time.sleep(2)

    last_logs = []
    try:
        monitor_log_file(LOG_FILE, firewall, last_logs)

    except KeyboardInterrupt:
        print("\n\n🛡️  Monitoring stopped by user. Castle has been secured. 🛡️")

if __name__ == "__main__":
    main()
