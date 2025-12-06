import os
import json
from typing import List, Dict

class ThreatCorrelationEngine:
    def __init__(self, log_file: str):
        """
        Initialize the Threat Correlation Engine.

        Parameters:
        log_file: Is the path to the JSON log file containing SIEM-Style events.
        When the engine is created it immediately loads logs into memory.
        """
        self.log_file = log_file
        self.logs = self.load_logs()                # Loads logs once during initialization

    def load_logs(self) -> List[Dict]:
        """
        Loads JSON logs from the given file.
        :return: A list of log entries, where each log entry is a dictionary.
        """
        with open(self.log_file, "r") as f:         # Open and Close the file when done, even if there is an error.
            return json.load(f)

    def detect_repeated_ip(self) -> List[str]:
        """
        Detect and return a lost of Source IP Addresses that appear more than once in the log dataset.
        Helps identify:
            - Repeated login attempts from a single source.
            - Possible Brute-Force behavior.
            - Suspicious persistent attackers scanning/probing the network.
        """

        seen = set()                                # Keeps track of IPs once seen
        repeated_IPs = set()                           # Stores IPs that appear more than once

        for entry in self.logs:
            """
            1. Takes the current log entry (a dictionary)
            2, Looks inside it for the key "src_ip"
            3. Gets the value (the actual IP address as a string)
            4. Stores it in the variable ip
            """
            ip = entry["src_ip"]                    # Extract src_ip from this log

            if ip in seen:                          # Has the IP Address from the log been seen before
                repeated_IPs.add(ip)                # If is in seen, then add it to the list of repeated IPs
            else:
                seen.add(ip)                        # No - first time, then remember it

        return list(repeated_IPs)

    def find_correlated_alerts(self, target_severity: int) -> List[List[int]]:
        """


        Find pairs of alerts whose severity score adds up to the target severity. (TowSum Algorithm)

        Why this matters:
            1. Two medium-severity alerts occurring together may indicate a high-risk correlated attack.
            2. Helps identify the multi-stage attacks when individual attacks look benign(harmless / not malicious).
            3. Used in SIEM correlation rule and threat scoring engines.

        :return: A list of [alertid1, alertid2] pairs, where their severity sum matches the target_severity.

                List[List[int]]
                  ↑     ↑    ↑
                  │     │    └→ each inner list contains integers (int)
                  │     └──────→ each element of the outer list is a list
                  └────────────→ the entire thing is a list
        """
        seen = {}                                   # Maps severity to alert_id
        pairs = []                                  # Stores matched alert pairs

        for entry in self.logs:
            alert_id = entry["id"]
            severity = entry["severity"]

            complement = target_severity - severity # Where severity is needed to match the target.

            # If we already have seen the alert with complementary severity,
            # then we have two alerts from a correlated pair
            if complement in seen:
                pairs.append([seen[complement], alert_id])
            else:
                seen[severity] = alert_id
        return pairs

# Test
if __name__ == "__main__":
    # Get the directory where this Python file is located
    current_dir = os.path.dirname(os.path.abspath(__file__))
    log_path = os.path.join(current_dir, "logs", "sample_logs.json")

    # Create engine using the sample logs
    engine = ThreatCorrelationEngine(log_path)

    # Detect IP Addresses
    print(f"Repeated IP Addresses: {engine.detect_repeated_ip()}")

    # Find correlated alerts where target_severity 12 = severity1 + severity 2
    print(f"Correlated alerts with severity 12: {engine.find_correlated_alerts(12)}")
