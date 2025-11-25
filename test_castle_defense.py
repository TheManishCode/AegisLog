# test_castle_defense.py

import unittest
import os
import time
from firewall import LogParser, IPBlockRule, KeywordRule, BruteForceRule, Firewall

class TestAtomicRules(unittest.TestCase):
    """Tests for stateless (atomic) rules and basic parsing."""
    def test_log_parser(self):
        log = "Nov 25 12:34:56 h sshd[123]: Failed password for user from 198.51.100.50"
        parsed = LogParser.parse(log)
        self.assertEqual(parsed['ip'], "198.51.100.50")
        self.assertTrue(parsed['is_failed_login'])

    def test_ip_block_rule(self):
        rule = IPBlockRule("HIGH", "1.2.3.4")
        self.assertIsNotNone(rule.process({'ip': '1.2.3.4'}, None))
        self.assertIsNone(rule.process({'ip': '5.6.7.8'}, None))

    def test_keyword_rule(self):
        rule = KeywordRule("CRITICAL", "exploit")
        self.assertIsNotNone(rule.process({'raw': 'An exploit was attempted'}, None))
        self.assertIsNone(rule.process({'raw': 'Everything is fine'}, None))


class TestCorrelationRules(unittest.TestCase):
    """Tests for stateful correlation rules like BruteForceRule."""
    def test_brute_force_rule_triggers(self):
        rule = BruteForceRule("CRITICAL", 3, 10)
        log1 = {'ip': '1.1.1.1', 'is_failed_login': True, 'timestamp': time.time()}
        log2 = {'ip': '1.1.1.1', 'is_failed_login': True, 'timestamp': time.time() + 1}
        log3 = {'ip': '1.1.1.1', 'is_failed_login': True, 'timestamp': time.time() + 2}
        self.assertIsNone(rule.process(log1, None))
        self.assertIsNone(rule.process(log2, None))
        self.assertIsNotNone(rule.process(log3, None))

    def test_brute_force_rule_time_window(self):
        rule = BruteForceRule("CRITICAL", 3, 10)
        log1 = {'ip': '1.1.1.1', 'is_failed_login': True, 'timestamp': time.time()}
        log2 = {'ip': '1.1.1.1', 'is_failed_login': True, 'timestamp': time.time() + 1}
        log3 = {'ip': '1.1.1.1', 'is_failed_login': True, 'timestamp': time.time() + 12}
        self.assertIsNone(rule.process(log1, None))
        self.assertIsNone(rule.process(log2, None))
        self.assertIsNone(rule.process(log3, None))


class TestSoarFeature(unittest.TestCase):
    """Tests the automated response (SOAR) feature."""
    def setUp(self):
        self.rules_path = "test_soar_rules.txt"
        with open(self.rules_path, 'w') as f:
            f.write("BRUTE_FORCE,2,10,CRITICAL\n")
        self.firewall = Firewall(self.rules_path)

    def tearDown(self):
        os.remove(self.rules_path)

    def test_dynamic_blocking_on_critical_threat(self):
        """Test that a critical threat triggers a temporary IP block."""
        # Pre-check: No dynamic rules
        self.assertEqual(len(self.firewall.dynamic_rules), 0)

        # Simulate a brute-force attack
        log1 = "Nov 25 10:00:00 h sshd[1]: Failed password for user from 5.5.5.5"
        log2 = "Nov 25 10:00:01 h sshd[2]: Failed password for user from 5.5.5.5"
        
        self.firewall.analyze_log_entry(log1)
        # Before the threshold is met, there should still be no dynamic rules
        self.assertEqual(len(self.firewall.dynamic_rules), 0)

        self.firewall.analyze_log_entry(log2)
        # After the threshold is met, a dynamic rule should be created
        self.assertEqual(len(self.firewall.dynamic_rules), 1)
        
        dynamic_rule = self.firewall.dynamic_rules[0]
        self.assertIsInstance(dynamic_rule, IPBlockRule)
        self.assertEqual(dynamic_rule.ip_address, "5.5.5.5")
        self.assertIsNotNone(dynamic_rule.duration)

    def test_dynamic_block_expiry(self):
        """Test that temporary blocks expire."""
        # Create a rule with a very short duration
        short_rule = IPBlockRule("HIGH", "1.2.3.4", duration=1)
        self.firewall.dynamic_rules.append(short_rule)
        
        # It should exist initially
        self.assertEqual(len(self.firewall.dynamic_rules), 1)
        
        # After waiting for it to expire...
        time.sleep(1.1)
        # A new analysis pass should clear the expired rule
        self.firewall.analyze_log_entry("Nov 25 10:00:03 h sshd[3]: Some other log")
        self.assertEqual(len(self.firewall.dynamic_rules), 0)

if __name__ == '__main__':
    unittest.main(argv=['first-arg-is-ignored'], exit=False)
