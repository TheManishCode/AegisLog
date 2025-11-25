# Castle Defense: A Cybersecurity Learning Lab

Welcome, Cybersecurity Specialist! This project isn't just a game; it's a hands-on lab designed to teach you the fundamental principles behind modern security tools. You are the defender of the castle, and this guide will explain the weapons in your arsenal.

## Core Concepts You Will Learn

This simulation demonstrates a simplified but powerful workflow used in every real-world Security Operations Center (SOC):
1.  **Log Analysis:** Reading and understanding security event data.
2.  **SIEM:** Detecting threats by correlating events.
3.  **SOAR:** Responding automatically to critical threats.

---

### 1. Log Analysis: Reading the Tea Leaves

Every event that happens on a network or computer generates a log. The `LIVE SECURITY EVENT LOG` in the simulation shows these events, formatted in a `syslog`-like style:

`Nov 25 12:34:56 webserver sshd[2145]: Failed password for invalid user 'admin' from 198.51.100.50 port 22`

- **`Nov 25 12:34:56`**: Timestamp
- **`webserver`**: Hostname (the machine where the event happened)
- **`sshd[2145]`**: Process and its ID
- **`Failed password...`**: The actual event message

The `LogParser` class in `firewall.py` is responsible for parsing these logs to extract key information like the IP address and specific event types (like a failed login). This is the first step in any security analysis pipeline.

---

### 2. SIEM: Finding the Needle in the Haystack

A **SIEM (Security Information and Event Management)** tool is the brain of a SOC. It collects logs from everywhere and looks for signs of an attack. In our simulation, the `Firewall` class acts as a basic SIEM.

It uses two types of rules defined in `rules.txt`:

#### a) Atomic Rules (Simple Detection)
These rules look for a single, obviously bad event.
- **`IP,198.51.100.50,MEDIUM`**: This is like a basic threat intelligence feed. It says, "I know this IP is bad. If you see it, create an alert."
- **`KEYWORD,exploit,CRITICAL`**: This looks for a scary word in the log. Real SIEMs do this to find malware or attack tool signatures.

#### b) Correlation Rules (Complex Detection)
This is where the real "intelligence" comes in. A single failed login is normal. Four failed logins from the same IP in one minute is not. A correlation rule connects multiple, seemingly normal events to find a larger pattern.

- **`BRUTE_FORCE,4,60,CRITICAL`**: This rule in `rules.txt` tells the SIEM: "If you see **4** failed logins from the same IP within **60** seconds, create a **CRITICAL** alert."

The `BruteForceRule` class in `firewall.py` maintains a history of recent failed logins to make this possible.

---

### 3. SOAR: The Automated Defense

**SOAR (Security Orchestration, Automation, and Response)** takes the alerts from the SIEM and *does something* about them. A human can't always respond at 3 AM, but a script can.

In our simulation, the `Firewall.respond_to_threat` method acts as our SOAR.

- When a **`CRITICAL`** threat is detected (like the brute-force attack), the SOAR engine automatically creates a temporary `IPBlockRule` for the attacker's IP.
- This new, dynamic rule is added to the firewall's active rule set for 60 seconds. You can see this happen in real-time under the `[SOAR] ACTIVE RESPONSE` section of the simulation.

This is a complete feedback loop: the system detects a threat and automatically deploys a defense to stop it, protecting the castle while you, the specialist, are still analyzing the situation.

---

### How to Experiment

- **Modify `rules.txt`**:
  - Lower the `BRUTE_FORCE` threshold to `2` attempts and watch the SOAR trigger more often.
  - Add a new `KEYWORD` rule for `traversal` and see if you can catch a directory traversal attack.
- **Enhance `firewall.py`**:
  - Try creating a new `CorrelationRule`. Could you detect if a user logs in successfully from two different IPs within 10 seconds (impossible travel)?
  - Modify the `respond_to_threat` function. What else could you do besides blocking an IP? (e.g., create a "high-priority" threat that doesn't get cleared from the screen).

Happy defending!
