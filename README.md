🛡️ Threat Correlation Engine

A lightweight Python-based cybersecurity analysis tool designed to detect suspicious activity patterns in log data. This engine simulates core SIEM (Security Information and Event Management) capabilities such as repeated IP detection, severity-based correlation, and multi-stage attack discovery.

📌 Overview

The Threat Correlation Engine reads log data from JSON files and performs automated analysis to identify potential security threats. It is built to mimic real-world SOC (Security Operations Center) workflows and demonstrates how scripting and automation can support incident detection.

This project is ideal for:

Cybersecurity analysts learning automation

SOC analysts building a scripting portfolio

Students practicing log analysis

Python developers exploring security use cases

🚀 Features
✔ 1. Repeated IP Detection

Identifies source IP addresses that appear multiple times in logs.
Repeated IP activity may indicate:

Brute-force login attempts

Persistent scanning

Unauthorized repeated access attempts

Example output:

Repeated IPs: ['192.168.1.10']

✔ 2. Severity-Based Alert Correlation

Finds pairs of alerts whose combined severity matches a specified threshold.
This technique is used in SIEM systems to detect:

Multi-stage attacks

Correlated events that individually seem low risk

Cumulative attack behaviors

Example:

engine.find_correlated_alerts(12)


Might return:

[[101, 103], [102, 104]]


Meaning:

Alerts 101 + 103 together indicate a combined severity of 12

Alerts 102 + 104 also correlate

📂 Project Structure
threat-correlation-engine/
│
├── correlation_engine.py      # Main analysis engine
├── logs/
│   └── sample_logs.json       # Example SIEM-style log data
├── modules/                   # (For future expansion: parsers, enrichers, utilities)
├── tests/                     # Unit tests for functionality
└── README.md                  # Project documentation

🔧 How It Works
1. Load Logs

The engine reads JSON logs from a file and loads them into memory:

self.logs = json.load(f)

2. Detect Repeated IPs

Uses a set to track previously seen IP addresses:

if ip in seen:
    repeated.add(ip)

3. Correlate Alerts by Severity

Applies a classic two-sum algorithm to detect correlated alerts:

complement = target_severity - severity
if complement in seen:
    pairs.append([seen[complement], alert_id])


This approach is fast, scalable, and commonly used in threat scoring logic.

▶️ Running the Engine
Run the script:
python correlation_engine.py

Sample Output:
Repeated IPs: ['192.168.1.10']
Correlated Alerts with severity 12: [[101, 103], [102, 104]]

🌱 Future Enhancements

Planned improvements for next iterations:

Time-based correlation (events within a specific time window)

MITRE ATT&CK technique grouping

CSV/JSON export of correlated alerts

Enrichment with GeoIP and threat intelligence

Full unit test suite

Diagram showing multi-stage attack flow

🧑‍💻 Skills Demonstrated

This project highlights critical cybersecurity and development skills:

Log analysis

Threat detection logic

Data parsing

Python scripting

SIEM-style correlation

Algorithmic thinking

Code documentation

Git/GitHub workflow