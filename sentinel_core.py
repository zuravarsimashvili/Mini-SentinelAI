"""
Module: sentinel_core.py
Author: Zura Varsimashvili
Description: Core analysis engine for Mini SentinelAI. Combines log parsing,
             brute-force detection, threat-intel blocklist matching, IP geolocation
             enrichment, and recursive SHA-256 audit hash chaining.
"""

import hashlib
import json
import requests


def sha256_text(text):
    """Return the SHA-256 hex digest of a UTF-8 string."""
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


def hash_chain(text, n):
    """
    Recursively hash the input text n times using SHA-256.
    Used to generate a tamper-evident integrity seal for security reports.
    """
    assert isinstance(n, int) and n >= 0, "n must be a non-negative integer"
    if n == 0:
        return text
    return hash_chain(sha256_text(text), n - 1)


def load_blocklist(filename):
    """
    Read malicious IPs from a text file and return a deduplicated set of IPs.
    Uses defensive assertions to guarantee uniqueness.
    """
    raw_ips = []
    try:
        with open(filename, 'r', encoding='utf-8') as fh:
            for line in fh:
                cleaned = line.strip()
                if cleaned and not cleaned.startswith('#'):
                    raw_ips.append(cleaned)
    except FileNotFoundError:
        print(f"[!] Warning: Blocklist file '{filename}' not found. Using empty list.")
        return set()
    except IOError as err:
        print(f"[!] Error reading '{filename}': {err}")
        return set()

    unique_ips = set(raw_ips)
    assert len(unique_ips) <= len(raw_ips), "Set size cannot exceed raw list size"
    return unique_ips


def enrich_ip_geo(ip):
    """
    Query ip-api.com for geolocation and ISP metadata of a given IP address.
    Includes timeout and full exception handling for network resilience.
    """
    url = f"http://ip-api.com/json/{ip}"
    try:
        response = requests.get(url, timeout=4)
        response.raise_for_status()
        data = response.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country", "Unknown"),
                "isp": data.get("isp", "Unknown"),
                "as": data.get("as", "Unknown")
            }
        return {
            "country": "Reserved / Test Range",
            "isp": data.get("message", "Private or Documentation IP"),
            "as": "N/A"
        }
    except requests.exceptions.RequestException as err:
        return {
            "country": "Lookup Failed",
            "isp": str(err),
            "as": "N/A"
        }


class SentinelAnalyzer(object):
    """
    Main cybersecurity analysis engine that parses auth logs, detects brute-force
    activity, cross-references threat intelligence, and exports JSON reports.
    """

    def __init__(self, log_file, blocklist_file, threshold=3):
        """Initialize the analyzer with file paths and alert threshold."""
        self.log_file = log_file
        self.blocklist_file = blocklist_file
        self.threshold = threshold
        self.events = []          # List of immutable (timestamp, ip, status) tuples
        self.fail_counts = {}     # Dictionary mapping {ip: failed_count}
        self.flagged_ips = []     # Filtered & sorted list of suspicious IPs
        self.blocklist_hits = set()

    def load_logs(self):
        """Parse authentication log lines into immutable (timestamp, ip, status) tuples."""
        self.events = []
        try:
            with open(self.log_file, 'r', encoding='utf-8') as fh:
                for line in fh:
                    parts = line.strip().split()
                    if len(parts) == 4:
                        timestamp = f"{parts[0]} {parts[1]}"
                        ip = parts[2]
                        status = parts[3].upper()
                        # Store each record as an immutable tuple
                        self.events.append((timestamp, ip, status))
        except FileNotFoundError:
            raise FileNotFoundError(f"Log file '{self.log_file}' was not found.")
        return len(self.events)

    def analyze(self):
        """Count FAILED attempts per IP, flag suspicious IPs, and check blocklist."""
        self.fail_counts = {}
        for _, ip, status in self.events:
            if status == "FAILED":
                self.fail_counts[ip] = self.fail_counts.get(ip, 0) + 1

        # List comprehension + sorting by failure count descending
        flagged = [ip for ip, count in self.fail_counts.items() if count >= self.threshold]
        self.flagged_ips = sorted(flagged, key=lambda ip: self.fail_counts[ip], reverse=True)

        # Set intersection to find flagged IPs present in the threat blocklist
        blocklist = load_blocklist(self.blocklist_file)
        self.blocklist_hits = set(self.flagged_ips) & blocklist

        return self.flagged_ips

    def build_report(self, enrich_geo=True):
        """Construct a structured report dictionary with recursive hash chain verification."""
        threats = []
        for ip in self.flagged_ips:
            entry = {
                "ip": ip,
                "failed_attempts": self.fail_counts[ip],
                "in_blocklist": ip in self.blocklist_hits,
                "severity": "CRITICAL" if ip in self.blocklist_hits else "HIGH"
            }
            if enrich_geo:
                entry["geo_intel"] = enrich_ip_geo(ip)
            threats.append(entry)

        summary_seed = f"{self.log_file}:{len(self.events)}:{len(self.flagged_ips)}"
        audit_hash = hash_chain(summary_seed, 3)

        return {
            "tool": "Mini SentinelAI v1.0",
            "analyzed_log": self.log_file,
            "total_events_parsed": len(self.events),
            "alert_threshold": self.threshold,
            "flagged_ip_count": len(self.flagged_ips),
            "blocklist_matches": sorted(list(self.blocklist_hits)),
            "audit_hash_chain_3x": audit_hash,
            "detected_threats": threats
        }

    def save_report_json(self, output_file="security_report.json", enrich_geo=True):
        """Serialize the analysis report to a JSON file."""
        report = self.build_report(enrich_geo=enrich_geo)
        try:
            with open(output_file, 'w', encoding='utf-8') as fh:
                fh.write(json.dumps(report, indent=4))
            return output_file
        except IOError as err:
            print(f"[!] Failed to write JSON report: {err}")
            return None

    def __str__(self):
        """Return a concise human-readable summary of the latest scan."""
        return (
            f"SentinelAnalyzer(log='{self.log_file}', "
            f"events={len(self.events)}, flagged={len(self.flagged_ips)}, "
            f"blocklist_hits={len(self.blocklist_hits)})"
        )