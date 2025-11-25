# firewall.py

import re
import datetime
import time

# --- Data Structures ---

class LogParser:
    """Parses structured log entries to extract key information."""
    IP_REGEX = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    FAILED_LOGIN_REGEX = re.compile(r'failed password for', re.IGNORECASE)

    @staticmethod
    def parse(log_string):
        """Parses a log string into a structured dictionary."""
        message = " ".join(log_string.strip().split()[4:])
        ip_match = LogParser.IP_REGEX.search(message)
        return {
            "timestamp": time.time(),
            "ip": ip_match.group(0) if ip_match else None,
            "is_failed_login": LogParser.FAILED_LOGIN_REGEX.search(message) is not None,
            "raw": log_string.strip()
        }

class Threat:
    """Represents a detected threat."""
    def __init__(self, description, severity, related_log=None):
        self.description = description
        self.severity = severity.upper()
        self.related_log = related_log

    def __str__(self):
        return f"ALERT (Level: {self.severity}): {self.description}"

# --- Rule Classes ---

class Rule:
    """Base class for firewall rules."""
    def __init__(self, severity, description=""):
        self.severity = severity

    def process(self, parsed_log, firewall): # Pass firewall for context
        raise NotImplementedError

class IPBlockRule(Rule):
    """Rule to block a specific IP. Can be temporary."""
    def __init__(self, severity, ip_address, duration=None):
        super().__init__(severity)
        self.ip_address = ip_address
        self.duration = duration
        self.created_at = time.time()
        if duration:
            self.description = f"TEMP BLOCK on {ip_address} for {duration}s"
        else:
            self.description = f"Forbidden IP: {ip_address}"

    def is_expired(self):
        if not self.duration:
            return False
        return time.time() > self.created_at + self.duration

    def process(self, parsed_log, firewall):
        if parsed_log and parsed_log.get("ip") == self.ip_address:
            return Threat(self.description, self.severity, parsed_log)
        return None

class KeywordRule(Rule):
    """Detects a keyword."""
    def __init__(self, severity, keyword):
        super().__init__(severity)
        self.keyword = keyword.lower()
        self.description = f"Keyword Detected: '{keyword}'"

    def process(self, parsed_log, firewall):
        if parsed_log and self.keyword in parsed_log.get("raw", "").lower():
            return Threat(self.description, self.severity, parsed_log)
        return None

class BruteForceRule(Rule):
    """Detects multiple failed logins from a single IP."""
    def __init__(self, severity, attempts, seconds):
        super().__init__(severity)
        self.attempts = attempts
        self.within_seconds = seconds
        self.description = f"Brute-Force ({attempts}+/{seconds}s)"
        self.failure_tracker = {}

    def process(self, parsed_log, firewall):
        if not (parsed_log and parsed_log.get("is_failed_login") and parsed_log.get("ip")):
            return None

        ip = parsed_log["ip"]
        current_time = parsed_log["timestamp"]
        self.failure_tracker.setdefault(ip, []).append(current_time)
        
        self.failure_tracker[ip] = [t for t in self.failure_tracker[ip] if current_time - t < self.within_seconds]

        if len(self.failure_tracker[ip]) >= self.attempts:
            self.failure_tracker[ip] = [] # Reset after detection
            threat_desc = f"{self.description} from IP {ip}"
            return Threat(threat_desc, self.severity, parsed_log)
        return None

# --- Main Firewall Class ---

class Firewall:
    """Manages rules, analyzes logs, and performs automated responses."""
    def __init__(self, rules_path):
        self.static_rules = []
        self.correlation_rules = []
        self.dynamic_rules = [] # For SOAR feature
        self.load_rules(rules_path)

    def load_rules(self, path):
        """Loads rules from the rules file."""
        try:
            with open(path, 'r') as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith('#'): continue
                    parts = [p.strip() for p in line.split(',')]
                    rule_type = parts[0].upper()

                    if rule_type == 'IP': self.static_rules.append(IPBlockRule(parts[2], parts[1]))
                    elif rule_type == 'KEYWORD': self.static_rules.append(KeywordRule(parts[2], parts[1]))
                    elif rule_type == 'BRUTE_FORCE': self.correlation_rules.append(BruteForceRule(parts[3], int(parts[1]), int(parts[2])))
        except FileNotFoundError:
            print(f"Warning: Rules file not found at {path}.")

    def respond_to_threat(self, threat):
        """Automated response (SOAR): block the IP for critical threats."""
        if threat.severity == "CRITICAL" and threat.related_log and threat.related_log.get("ip"):
            ip_to_block = threat.related_log["ip"]
            # Avoid adding duplicate dynamic blocks
            if not any(rule.ip_address == ip_to_block for rule in self.dynamic_rules):
                print(f"SOAR ACTION: Temporarily blocking {ip_to_block} for 60 seconds.")
                block_rule = IPBlockRule("HIGH", ip_to_block, duration=60)
                self.dynamic_rules.append(block_rule)

    def analyze_log_entry(self, log_string):
        """Analyzes a log, returns threats, and triggers responses."""
        threats = []
        parsed_log = LogParser.parse(log_string)
        if not parsed_log: return threats

        # Check and prune expired dynamic rules
        self.dynamic_rules = [rule for rule in self.dynamic_rules if not rule.is_expired()]
        
        # Process all rule types
        all_rules = self.static_rules + self.dynamic_rules + self.correlation_rules
        for rule in all_rules:
            threat = rule.process(parsed_log, self)
            if threat:
                threats.append(threat)
                self.respond_to_threat(threat) # Trigger SOAR
                
        return threats
