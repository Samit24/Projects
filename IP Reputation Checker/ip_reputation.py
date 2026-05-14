#!/usr/bin/env python3
"""
=============================================================
  IP Reputation Checker
  Author  : Samit Pudasaini | Suzeron
  Version : 1.0
  Queries AbuseIPDB & VirusTotal APIs, outputs CSV + JSON
=============================================================
"""

import re
import os
import csv
import json
import time
import argparse
import urllib.request
import urllib.error
import urllib.parse
from datetime import datetime

# ── ANSI Colors ──────────────────────────────────────────────
RED     = "\033[91m"
YELLOW  = "\033[93m"
GREEN   = "\033[92m"
CYAN    = "\033[96m"
WHITE   = "\033[97m"
DIM     = "\033[2m"
BOLD    = "\033[1m"
RESET   = "\033[0m"

BANNER = f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════╗
║           IP Reputation Checker v1.0                    ║
║           Author: Samit Pudasaini | Suzeron             ║
╚══════════════════════════════════════════════════════════╝
{RESET}"""

# ── Config ───────────────────────────────────────────────────
# Get free API keys:
# AbuseIPDB : https://www.abuseipdb.com/api
# VirusTotal: https://www.virustotal.com/gui/my-apikey
ABUSEIPDB_KEY  = "YOUR_ABUSEIPDB_API_KEY"
VIRUSTOTAL_KEY = "YOUR_VIRUSTOTAL_API_KEY"

# Request timeout seconds
TIMEOUT = 10

# ── Known Malicious IPs for Demo (no API needed) ─────────────
DEMO_THREAT_DB = {
    "185.220.101.1":  {"abuse_score": 100, "country": "DE", "isp": "Tor Exit Node",     "reports": 892, "vt_malicious": 45, "vt_total": 70, "categories": ["Brute-Force", "DDoS"]},
    "192.168.1.105":  {"abuse_score": 85,  "country": "CN", "isp": "Unknown ISP",        "reports": 312, "vt_malicious": 30, "vt_total": 70, "categories": ["SSH Brute-Force", "Port Scan"]},
    "203.0.113.77":   {"abuse_score": 72,  "country": "RU", "isp": "Shady Hosting Ltd",  "reports": 198, "vt_malicious": 18, "vt_total": 70, "categories": ["Phishing", "Malware"]},
    "198.51.100.22":  {"abuse_score": 55,  "country": "US", "isp": "VPN Provider",       "reports": 87,  "vt_malicious": 8,  "vt_total": 70, "categories": ["VPN", "Port Scan"]},
    "10.0.0.5":       {"abuse_score": 0,   "country": "NP", "isp": "Internal Network",   "reports": 0,   "vt_malicious": 0,  "vt_total": 70, "categories": []},
    "8.8.8.8":        {"abuse_score": 0,   "country": "US", "isp": "Google LLC",         "reports": 0,   "vt_malicious": 0,  "vt_total": 70, "categories": []},
    "1.1.1.1":        {"abuse_score": 0,   "country": "AU", "isp": "Cloudflare",         "reports": 0,   "vt_malicious": 0,  "vt_total": 70, "categories": []},
}

results = []


# ══════════════════════════════════════════════════════════════
#  VALIDATION
# ══════════════════════════════════════════════════════════════

def is_valid_ip(ip):
    ip = ip.strip()
    pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}$|"
        r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$"
    )
    return bool(pattern.match(ip))


def is_private_ip(ip):
    private_ranges = [
        r"^10\.",
        r"^172\.(1[6-9]|2\d|3[01])\.",
        r"^192\.168\.",
        r"^127\.",
        r"^169\.254\.",
        r"^::1$",
        r"^fc", r"^fd",
    ]
    return any(re.match(p, ip) for p in private_ranges)


# ══════════════════════════════════════════════════════════════
#  API QUERIES
# ══════════════════════════════════════════════════════════════

def query_abuseipdb(ip):
    """Query AbuseIPDB for IP reputation."""
    if ABUSEIPDB_KEY == "YOUR_ABUSEIPDB_API_KEY":
        return None  # No key set, use demo mode

    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90&verbose"
    req = urllib.request.Request(url)
    req.add_header("Key", ABUSEIPDB_KEY)
    req.add_header("Accept", "application/json")

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read().decode())["data"]
            return {
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "country":     data.get("countryCode", "??"),
                "isp":         data.get("isp", "Unknown"),
                "reports":     data.get("totalReports", 0),
                "categories":  [],
            }
    except Exception as e:
        print(f"  {YELLOW}[!] AbuseIPDB error for {ip}: {e}{RESET}")
        return None


def query_virustotal(ip):
    """Query VirusTotal for IP reputation."""
    if VIRUSTOTAL_KEY == "YOUR_VIRUSTOTAL_API_KEY":
        return None  # No key set

    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    req = urllib.request.Request(url)
    req.add_header("x-apikey", VIRUSTOTAL_KEY)

    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            data = json.loads(resp.read().decode())
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {
                "vt_malicious": stats.get("malicious", 0),
                "vt_total":     sum(stats.values()),
            }
    except Exception as e:
        print(f"  {YELLOW}[!] VirusTotal error for {ip}: {e}{RESET}")
        return None


# ══════════════════════════════════════════════════════════════
#  RISK SCORING
# ══════════════════════════════════════════════════════════════

def calculate_risk(abuse_score, vt_malicious, vt_total, reports):
    score = 0
    score += abuse_score * 0.5                          # 0–50 pts
    if vt_total > 0:
        score += (vt_malicious / vt_total) * 30        # 0–30 pts
    if reports > 100:
        score += 20
    elif reports > 50:
        score += 10
    elif reports > 10:
        score += 5
    return min(int(score), 100)


def get_verdict(risk):
    if risk >= 80:
        return "MALICIOUS",   f"{RED}{BOLD}"
    elif risk >= 50:
        return "HIGH RISK",   f"{RED}"
    elif risk >= 25:
        return "SUSPICIOUS",  f"{YELLOW}"
    else:
        return "CLEAN",       f"{GREEN}"


# ══════════════════════════════════════════════════════════════
#  SINGLE IP ANALYSIS
# ══════════════════════════════════════════════════════════════

def analyze_ip(ip, demo_mode=False):
    ip = ip.strip()

    if not is_valid_ip(ip):
        print(f"  {YELLOW}[!] Skipping invalid IP: {ip}{RESET}")
        return

    print(f"\n{BOLD}{CYAN}  Checking: {ip}{RESET}")

    # Private IP
    if is_private_ip(ip):
        print(f"  {GREEN}[✓] Private/Internal IP — skipping external lookup{RESET}")
        result = {
            "ip": ip, "country": "Internal", "isp": "Private Network",
            "abuse_score": 0, "vt_malicious": 0, "vt_total": 0,
            "reports": 0, "risk_score": 0, "verdict": "INTERNAL",
            "categories": [], "timestamp": datetime.now().isoformat(),
        }
        results.append(result)
        print_ip_result(result)
        return

    abuse_data = None
    vt_data    = None

    if demo_mode:
        # Use local demo database
        demo = DEMO_THREAT_DB.get(ip, {
            "abuse_score": 0, "country": "??", "isp": "Unknown",
            "reports": 0, "vt_malicious": 0, "vt_total": 70, "categories": []
        })
        abuse_data = {k: demo[k] for k in ["abuse_score", "country", "isp", "reports", "categories"]}
        vt_data    = {"vt_malicious": demo["vt_malicious"], "vt_total": demo["vt_total"]}
    else:
        abuse_data = query_abuseipdb(ip)
        vt_data    = query_virustotal(ip)
        time.sleep(0.5)  # Rate limit courtesy

    # Fallback defaults
    if not abuse_data:
        abuse_data = {"abuse_score": 0, "country": "??", "isp": "Unknown", "reports": 0, "categories": []}
    if not vt_data:
        vt_data = {"vt_malicious": 0, "vt_total": 0}

    risk = calculate_risk(
        abuse_data["abuse_score"],
        vt_data["vt_malicious"],
        vt_data["vt_total"],
        abuse_data["reports"],
    )
    verdict, _ = get_verdict(risk)

    result = {
        "ip":           ip,
        "country":      abuse_data["country"],
        "isp":          abuse_data["isp"],
        "abuse_score":  abuse_data["abuse_score"],
        "vt_malicious": vt_data["vt_malicious"],
        "vt_total":     vt_data["vt_total"],
        "reports":      abuse_data["reports"],
        "risk_score":   risk,
        "verdict":      verdict,
        "categories":   abuse_data.get("categories", []),
        "timestamp":    datetime.now().isoformat(),
    }
    results.append(result)
    print_ip_result(result)


def print_ip_result(r):
    verdict, col = get_verdict(r["risk_score"])
    cats = ", ".join(r["categories"]) if r["categories"] else "None"

    print(f"  {DIM}Country      : {r['country']}{RESET}")
    print(f"  {DIM}ISP          : {r['isp']}{RESET}")
    print(f"  {DIM}Abuse Score  : {r['abuse_score']}/100{RESET}")
    print(f"  {DIM}VT Detections: {r['vt_malicious']} / {r['vt_total']} engines{RESET}")
    print(f"  {DIM}Total Reports: {r['reports']}{RESET}")
    print(f"  {DIM}Categories   : {cats}{RESET}")
    print(f"  {DIM}Risk Score   : {r['risk_score']}/100{RESET}")
    print(f"  Verdict      : {col}{BOLD}{verdict}{RESET}")
    print(f"  {DIM}{'─'*50}{RESET}")


# ══════════════════════════════════════════════════════════════
#  BULK INPUT
# ══════════════════════════════════════════════════════════════

def load_ips_from_file(filepath):
    ips = []
    try:
        with open(filepath, "r") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    ips.append(line)
    except FileNotFoundError:
        print(f"{RED}[!] File not found: {filepath}{RESET}")
    return ips


# ══════════════════════════════════════════════════════════════
#  REPORT SAVING
# ══════════════════════════════════════════════════════════════

def save_reports(output_dir):
    os.makedirs(output_dir, exist_ok=True)
    now = datetime.now().strftime("%Y%m%d_%H%M%S")

    # CSV
    csv_path = os.path.join(output_dir, f"ip_reputation_{now}.csv")
    fieldnames = ["ip", "country", "isp", "abuse_score", "vt_malicious",
                  "vt_total", "reports", "risk_score", "verdict", "categories", "timestamp"]
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for r in results:
            row = dict(r)
            row["categories"] = ", ".join(r["categories"])
            writer.writerow(row)
    print(f"\n{GREEN}[+] CSV report  → {csv_path}{RESET}")

    # JSON
    json_path = os.path.join(output_dir, f"ip_reputation_{now}.json")
    with open(json_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"{GREEN}[+] JSON report → {json_path}{RESET}")

    # Summary text
    txt_path = os.path.join(output_dir, f"ip_reputation_{now}.txt")
    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1

    with open(txt_path, "w") as f:
        f.write("IP REPUTATION CHECK REPORT\n")
        f.write(f"Generated  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total IPs  : {len(results)}\n")
        f.write("=" * 70 + "\n\n")
        for r in results:
            f.write(f"IP         : {r['ip']}\n")
            f.write(f"Country    : {r['country']}  |  ISP: {r['isp']}\n")
            f.write(f"Abuse Score: {r['abuse_score']}/100\n")
            f.write(f"VT Results : {r['vt_malicious']}/{r['vt_total']} engines flagged\n")
            f.write(f"Risk Score : {r['risk_score']}/100\n")
            f.write(f"Verdict    : {r['verdict']}\n")
            if r["categories"]:
                f.write(f"Categories : {', '.join(r['categories'])}\n")
            f.write("-" * 70 + "\n")
        f.write("\nSUMMARY\n" + "=" * 70 + "\n")
        for verdict, count in counts.items():
            f.write(f"  {verdict}: {count} IP(s)\n")
    print(f"{GREEN}[+] Text report → {txt_path}{RESET}")


def print_summary():
    print(f"\n{BOLD}{CYAN}{'═'*60}{RESET}")
    print(f"{BOLD}  SCAN SUMMARY — {len(results)} IPs Checked{RESET}")
    print(f"{BOLD}{CYAN}{'═'*60}{RESET}")

    counts = {}
    for r in results:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1

    colors = {"MALICIOUS": RED+BOLD, "HIGH RISK": RED, "SUSPICIOUS": YELLOW,
              "CLEAN": GREEN, "INTERNAL": CYAN}
    for verdict, count in counts.items():
        col = colors.get(verdict, WHITE)
        print(f"  {col}{verdict}{RESET}  →  {count} IP(s)")

    high_risk = [r for r in results if r["risk_score"] >= 50]
    if high_risk:
        print(f"\n  {RED}{BOLD}IPs Requiring Immediate Action:{RESET}")
        for r in high_risk:
            print(f"    {RED}►{RESET} {r['ip']}  [{r['verdict']}]  Risk={r['risk_score']}/100")

    print(f"{BOLD}{CYAN}{'═'*60}{RESET}\n")


# ══════════════════════════════════════════════════════════════
#  DEMO MODE
# ══════════════════════════════════════════════════════════════

DEMO_IPS = [
    "185.220.101.1",   # Tor exit node — malicious
    "192.168.1.105",   # Brute forcer
    "203.0.113.77",    # Phishing server
    "198.51.100.22",   # VPN / suspicious
    "10.0.0.5",        # Internal — clean
    "8.8.8.8",         # Google DNS — clean
    "1.1.1.1",         # Cloudflare — clean
]


def run_demo():
    print(f"{YELLOW}[*] Demo mode — using built-in threat database (no API key needed){RESET}")
    print(f"{DIM}    To use real APIs: set ABUSEIPDB_KEY and VIRUSTOTAL_KEY in the script{RESET}\n")

    # Save sample IP list
    os.makedirs("sample_ips", exist_ok=True)
    ip_file = "sample_ips/ip_list.txt"
    with open(ip_file, "w") as f:
        f.write("# SOC Incident — IPs extracted from logs\n")
        for ip in DEMO_IPS:
            f.write(ip + "\n")
    print(f"{GREEN}[+] Sample IP list saved: {ip_file}{RESET}\n")

    print(f"{BOLD}{CYAN}Starting IP reputation checks...{RESET}")
    print(f"{'─'*60}")

    for ip in DEMO_IPS:
        analyze_ip(ip, demo_mode=True)

    print_summary()
    save_reports("reports")


# ══════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="IP Reputation Checker by Samit Pudasaini"
    )
    parser.add_argument("--ip",     help="Single IP address to check")
    parser.add_argument("--file",   help="Text file with one IP per line")
    parser.add_argument("--output", default="reports", help="Output directory (default: reports)")
    parser.add_argument("--demo",   action="store_true", help="Run demo with sample IPs")
    args = parser.parse_args()

    use_demo = ABUSEIPDB_KEY == "YOUR_ABUSEIPDB_API_KEY"

    if args.demo or (not args.ip and not args.file):
        run_demo()
        return

    ips = []
    if args.ip:
        ips = [args.ip]
    elif args.file:
        ips = load_ips_from_file(args.file)

    if not ips:
        print(f"{RED}[!] No valid IPs to process.{RESET}")
        return

    print(f"{BOLD}{CYAN}Checking {len(ips)} IP(s)...{RESET}\n{'─'*60}")
    for ip in ips:
        analyze_ip(ip, demo_mode=use_demo)

    print_summary()
    save_reports(args.output)


if __name__ == "__main__":
    main()
