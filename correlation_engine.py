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
        repeated_IPs = []                           # Stores IPs that appear more than once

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

