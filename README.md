# Mini SentinelAI — Defensive Log Analyzer & Threat-Intel Engine

A modular, command-line cybersecurity tool written in Python 3 that parses authentication logs, detects brute-force login patterns, cross-references suspicious IP addresses against a threat intelligence blocklist, enriches findings via an external geolocation API, and exports tamper-evident JSON reports sealed with a recursive SHA-256 hash chain.

---

## Features

- **Authentication Log Parsing:** Reads raw authentication events and stores records as immutable `(timestamp, ip, status)` tuples.
- **Brute-Force Detection:** Aggregates `FAILED` login attempts per IP using dictionaries, filters suspicious sources above a configurable threshold, and ranks threats by severity.
- **Threat-Intel Blocklist Matching:** Deduplicates malicious IP feeds via Python `set` structures (backed by defensive assertions) and detects intersections with active attackers.
- **Live IP Geolocation Enrichment:** Queries `ip-api.com` with timeout protection and exception handling to retrieve country and ISP metadata.
- **Tamper-Evident JSON Reporting:** Generates structured `security_report.json` reports sealed using a recursive SHA-256 hash chain (`hash_chain`).

---

## Project Structure

```text
Mini SentinelAI/
├── Zura_Varsimashvili.py   # Main CLI entry point and interactive menu
├── sentinel_core.py        # Core OOP analysis engine (SentinelAnalyzer) & helpers
├── auth_log.txt            # Sample authentication log dataset (TEST-NET IPs)
├── blocklist.txt           # Sample threat intelligence IP blocklist
├── security_report.json    # Generated JSON security report (after running Option 3)
└── README.md               # Project documentation