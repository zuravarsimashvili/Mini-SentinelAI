"""
Name: Zura Varsimashvili      Student ID: 62002005754 (z_varsimashvili@cu.edu.ge)
Tool: Mini SentinelAI — Log Analyzer & Threat-Intel IP Checker (Option G)
Description: Command-line defensive security tool that parses authentication logs,
             detects brute-force login attempts, cross-references suspicious IPs
             against a deduplicated threat blocklist, enriches findings via an IP
             geolocation API, and generates a tamper-evident JSON report sealed with
             a recursive SHA-256 hash chain.
Libraries: requests (install via: pip install requests), standard library (json, hashlib)
"""

import sentinel_core


def print_banner():
    """Display the CLI application header."""
    print("\n" + "=" * 60)
    print("   MINI SENTINEL-AI  |  Defensive Log & Threat-Intel Engine")
    print("=" * 60)


def get_valid_threshold(default=3):
    """Prompt the user for a positive integer brute-force alert threshold."""
    raw = input(f"Enter failed-login alert threshold [default={default}]: ").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        if value < 1:
            print("[!] Threshold must be at least 1. Using default.")
            return default
        return value
    except ValueError:
        print("[!] Invalid number entered. Using default.")
        return default


def display_analysis_summary(analyzer):
    """Print detailed per-IP failure statistics and blocklist matches."""
    print("\n--- Authentication Failure Breakdown ---")
    if not analyzer.fail_counts:
        print("No FAILED login attempts recorded.")
        return

    for ip, count in sorted(analyzer.fail_counts.items(), key=lambda item: item[1], reverse=True):
        flag = " [FLAGGED]" if ip in analyzer.flagged_ips else ""
        intel = " [KNOWN THREAT - BLOCKLIST]" if ip in analyzer.blocklist_hits else ""
        print(f"  IP: {ip:<16} | Failed Attempts: {count:<3}{flag}{intel}")

    print("-" * 40)
    print(f"Summary: {analyzer}")


def run_geo_lookup(analyzer):
    """Enrich all flagged suspicious IPs using the ip-api.com geolocation service."""
    if not analyzer.flagged_ips:
        print("\n[!] No flagged IPs to enrich. Run log analysis first (Option 1).")
        return

    print("\n--- Threat-Intel IP Geolocation Enrichment ---")
    for ip in analyzer.flagged_ips:
        info = sentinel_core.enrich_ip_geo(ip)
        print(f"  {ip:<16} -> Country: {info['country']} | ISP: {info['isp']}")


def verify_custom_hash_chain():
    """Interactive demonstration of the recursive SHA-256 hash chain."""
    text = input("\nEnter text or log snippet to seal: ").strip()
    if not text:
        print("[!] Empty input skipped.")
        return
    try:
        rounds = int(input("Enter recursive hashing depth (1-10): ").strip())
        if not (1 <= rounds <= 10):
            print("[!] Please choose a depth between 1 and 10.")
            return
        digest = sentinel_core.hash_chain(text, rounds)
        print(f"Recursive SHA-256 ({rounds}x): {digest}")
    except ValueError:
        print("[!] Depth must be an integer.")


def main():
    """Main interactive menu loop for Mini SentinelAI."""
    print_banner()
    analyzer = sentinel_core.SentinelAnalyzer(
        log_file="auth_log.txt",
        blocklist_file="blocklist.txt",
        threshold=3
    )

    while True:
        print("\nMenu:")
        print("  1) Analyze authentication log (auth_log.txt)")
        print("  2) Enrich flagged IPs with Geolocation API")
        print("  3) Export JSON security report (security_report.json)")
        print("  4) Test recursive SHA-256 hash chain")
        print("  5) Change alert threshold / log file")
        print("  0) Exit")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            try:
                total = analyzer.load_logs()
                analyzer.analyze()
                print(f"\n[+] Successfully parsed {total} log events.")
                display_analysis_summary(analyzer)
            except FileNotFoundError as err:
                print(f"\n[!] Error: {err}")

        elif choice == "2":
            run_geo_lookup(analyzer)

        elif choice == "3":
            if not analyzer.events:
                print("\n[!] Please analyze a log file first (Option 1).")
                continue
            saved_path = analyzer.save_report_json("security_report.json", enrich_geo=True)
            if saved_path:
                print(f"\n[+] Tamper-evident JSON report saved to '{saved_path}'.")

        elif choice == "4":
            verify_custom_hash_chain()

        elif choice == "5":
            new_log = input(f"Log filename [current={analyzer.log_file}]: ").strip()
            if new_log:
                analyzer.log_file = new_log
            analyzer.threshold = get_valid_threshold(analyzer.threshold)
            print(f"[+] Updated settings -> File: {analyzer.log_file}, Threshold: {analyzer.threshold}")

        elif choice == "0":
            print("\nExiting Mini SentinelAI. Stay secure!")
            break

        else:
            print("\n[!] Invalid option. Please enter a number from 0 to 5.")


if __name__ == "__main__":
    main()