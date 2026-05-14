#!/usr/bin/env python3
"""
=============================================================
  SOC Log Parser & Alert Generator
  Author  : Samit Pudasaini | Suzeron
  Version : 1.0
  Supports: Windows Event Logs (XML) & Linux Syslog (auth.log)
=============================================================
"""

import re
import os
import sys
import json
import argparse
from datetime import datetime
from collections import defaultdict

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
║        SOC Log Parser & Alert Generator v1.0            ║
║        Author: Samit Pudasaini | Suzeron                ║
╚══════════════════════════════════════════════════════════╝
{RESET}"""


# ── Severity Levels ──────────────────────────────────────────
SEVERITY = {
    "CRITICAL": f"{RED}{BOLD}[CRITICAL]{RESET}",
    "HIGH":     f"{RED}[HIGH]{RESET}",
    "MEDIUM":   f"{YELLOW}[MEDIUM]{RESET}",
    "LOW":      f"{GREEN}[LOW]{RESET}",
    "INFO":     f"{CYAN}[INFO]{RESET}",
}


# ── Alert Data Store ─────────────────────────────────────────
alerts = []


def add_alert(severity, source, event_id, message, raw_line="", timestamp=""):
    alerts.append({
        "timestamp":  timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "severity":   severity,
        "source":     source,
        "event_id":   str(event_id),
        "message":    message,
        "raw":        raw_line.strip()
    })
    label = SEVERITY.get(severity, f"[{severity}]")
    ts    = alerts[-1]["timestamp"]
    print(f"{DIM}{ts}{RESET}  {label}  {CYAN}[{source}]{RESET}  {WHITE}{message}{RESET}")


# ══════════════════════════════════════════════════════════════
#  WINDOWS EVENT LOG PARSER  (XML / .evtx exported as XML)
# ══════════════════════════════════════════════════════════════

# Detection rules: (EventID, severity, message)
WINDOWS_RULES = {
    "4625": ("HIGH",     "Failed logon attempt detected"),
    "4648": ("MEDIUM",   "Logon using explicit credentials"),
    "4720": ("HIGH",     "New user account created"),
    "4722": ("MEDIUM",   "User account enabled"),
    "4724": ("MEDIUM",   "Password reset attempt"),
    "4728": ("HIGH",     "User added to privileged group"),
    "4732": ("HIGH",     "User added to local Administrators group"),
    "4756": ("HIGH",     "User added to universal security group"),
    "4768": ("LOW",      "Kerberos authentication ticket requested"),
    "4769": ("MEDIUM",   "Kerberos service ticket requested"),
    "4771": ("HIGH",     "Kerberos pre-authentication failed"),
    "4776": ("MEDIUM",   "Domain controller credential validation"),
    "4798": ("LOW",      "User local group membership enumerated"),
    "4799": ("LOW",      "Security-enabled local group membership enumerated"),
    "4946": ("MEDIUM",   "Windows Firewall rule added"),
    "4950": ("MEDIUM",   "Windows Firewall setting changed"),
    "7045": ("HIGH",     "New service installed on system"),
    "1102": ("CRITICAL", "Audit log cleared — possible cover-up"),
    "4697": ("HIGH",     "Service installed in the system"),
    "4698": ("HIGH",     "Scheduled task created"),
    "4702": ("MEDIUM",   "Scheduled task updated"),
    "4657": ("MEDIUM",   "Registry value modified"),
    "4663": ("LOW",      "File object access attempt"),
}

# Brute force threshold
BRUTE_FORCE_THRESHOLD = 5


def parse_windows_xml(filepath):
    """Parse exported Windows Event Log XML file."""
    print(f"\n{BOLD}{CYAN}[*] Parsing Windows Event Log: {filepath}{RESET}\n")

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except FileNotFoundError:
        print(f"{RED}[!] File not found: {filepath}{RESET}")
        return

    # Extract individual Event blocks
    events = re.findall(r"<Event\b.*?</Event>", content, re.DOTALL)
    if not events:
        print(f"{YELLOW}[!] No <Event> blocks found. Make sure file is XML-exported from Event Viewer.{RESET}")
        return

    failed_logins = defaultdict(int)  # ip/user -> count

    for event in events:
        # Event ID
        eid_match = re.search(r"<EventID[^>]*>(\d+)</EventID>", event)
        if not eid_match:
            continue
        eid = eid_match.group(1)

        # Timestamp
        ts_match = re.search(r'SystemTime=["\']([^"\']+)["\']', event)
        timestamp = ts_match.group(1)[:19].replace("T", " ") if ts_match else ""

        # Computer
        comp_match = re.search(r"<Computer>([^<]+)</Computer>", event)
        computer = comp_match.group(1) if comp_match else "Unknown"

        # Subject username
        user_match = re.search(r"<Data Name=['\"]SubjectUserName['\"]>([^<]+)</Data>", event)
        username = user_match.group(1) if user_match else ""

        # Target username (for logon events)
        target_match = re.search(r"<Data Name=['\"]TargetUserName['\"]>([^<]+)</Data>", event)
        target_user = target_match.group(1) if target_match else ""

        # IP address
        ip_match = re.search(r"<Data Name=['\"]IpAddress['\"]>([^<]+)</Data>", event)
        ip = ip_match.group(1) if ip_match else ""

        if eid in WINDOWS_RULES:
            severity, base_msg = WINDOWS_RULES[eid]
            detail_parts = []
            if target_user and target_user not in ("-", ""):
                detail_parts.append(f"User={target_user}")
            elif username and username not in ("-", ""):
                detail_parts.append(f"User={username}")
            if ip and ip not in ("-", "::1", ""):
                detail_parts.append(f"IP={ip}")
            detail_parts.append(f"Host={computer}")
            detail = " | ".join(detail_parts)
            msg = f"EventID {eid} — {base_msg}" + (f" | {detail}" if detail else "")
            add_alert(severity, "WinEvent", eid, msg, event[:120], timestamp)

            # Track brute force
            if eid == "4625" and ip:
                failed_logins[ip] += 1
                if failed_logins[ip] == BRUTE_FORCE_THRESHOLD:
                    add_alert("CRITICAL", "WinEvent", "BruteForce",
                              f"Brute force detected from IP={ip} — {failed_logins[ip]} failed logins",
                              "", timestamp)

    print(f"\n{DIM}Windows parsing complete. {len(events)} events scanned.{RESET}")


# ══════════════════════════════════════════════════════════════
#  LINUX SYSLOG PARSER  (auth.log / syslog)
# ══════════════════════════════════════════════════════════════

SYSLOG_RULES = [
    # (regex pattern, severity, message template)
    (r"Failed password for(?: invalid user)? (\S+) from ([\d.]+)",
     "HIGH", "SSH failed password | User={0} | IP={1}"),

    (r"Invalid user (\S+) from ([\d.]+)",
     "HIGH", "SSH invalid user login attempt | User={0} | IP={1}"),

    (r"Accepted password for (\S+) from ([\d.]+)",
     "INFO", "SSH successful login | User={0} | IP={1}"),

    (r"Accepted publickey for (\S+) from ([\d.]+)",
     "INFO", "SSH publickey login | User={0} | IP={1}"),

    (r"sudo:\s+(\S+)\s+: TTY=\S+ ; PWD=\S+ ; USER=(\S+) ; COMMAND=(.*)",
     "MEDIUM", "Sudo command executed | User={0} -> {1} | CMD={2}"),

    (r"sudo:.*authentication failure.*user=(\S+)",
     "HIGH", "Sudo authentication failure | User={0}"),

    (r"useradd.*name=(\S+)",
     "HIGH", "New user account created | User={0}"),

    (r"userdel.*name=(\S+)",
     "HIGH", "User account deleted | User={0}"),

    (r"usermod.*name=(\S+)",
     "MEDIUM", "User account modified | User={0}"),

    (r"session opened for user root",
     "HIGH", "Root session opened"),

    (r"repeated login failures.*FROM ([\d.]+)",
     "CRITICAL", "Repeated login failures (brute force) | IP={0}"),

    (r"POSSIBLE BREAK-IN ATTEMPT",
     "CRITICAL", "Possible break-in attempt detected by sshd"),

    (r"PAM.*service\(su\).*authentication failure.*user=(\S+)",
     "HIGH", "Su authentication failure | User={0}"),

    (r"kernel.*\[UFW BLOCK\].*SRC=([\d.]+).*DST=([\d.]+)",
     "MEDIUM", "UFW firewall blocked connection | SRC={0} -> DST={1}"),

    (r"kernel.*iptables.*SRC=([\d.]+)",
     "MEDIUM", "IPTables blocked packet | SRC={0}"),
]

SSH_FAIL_THRESHOLD = 5


def parse_syslog(filepath):
    """Parse Linux auth.log or syslog file."""
    print(f"\n{BOLD}{CYAN}[*] Parsing Linux Syslog: {filepath}{RESET}\n")

    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"{RED}[!] File not found: {filepath}{RESET}")
        return

    ssh_fails = defaultdict(int)

    for line in lines:
        line = line.rstrip()
        if not line:
            continue

        # Extract timestamp (first 15 chars usually "Mon DD HH:MM:SS")
        ts_match = re.match(r"^(\w{3}\s+\d+\s+[\d:]+)", line)
        timestamp = ts_match.group(1) if ts_match else ""

        for pattern, severity, msg_template in SYSLOG_RULES:
            match = re.search(pattern, line, re.IGNORECASE)
            if match:
                groups = match.groups()
                try:
                    message = msg_template.format(*groups)
                except IndexError:
                    message = msg_template

                add_alert(severity, "Syslog", "–", message, line, timestamp)

                # Track SSH brute force
                if "SSH failed password" in message or "SSH invalid user" in message:
                    ip_match = re.search(r"IP=([\d.]+)", message)
                    if ip_match:
                        ip = ip_match.group(1)
                        ssh_fails[ip] += 1
                        if ssh_fails[ip] == SSH_FAIL_THRESHOLD:
                            add_alert("CRITICAL", "Syslog", "BruteForce",
                                      f"SSH brute force detected | IP={ip} — {ssh_fails[ip]} failures",
                                      line, timestamp)
                break  # one rule per line

    print(f"\n{DIM}Syslog parsing complete. {len(lines)} lines scanned.{RESET}")


# ══════════════════════════════════════════════════════════════
#  REPORT WRITER
# ══════════════════════════════════════════════════════════════

def print_summary():
    counts = defaultdict(int)
    for a in alerts:
        counts[a["severity"]] += 1

    print(f"\n{BOLD}{CYAN}{'═'*60}{RESET}")
    print(f"{BOLD}  ALERT SUMMARY{RESET}")
    print(f"{BOLD}{CYAN}{'═'*60}{RESET}")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if counts[sev]:
            label = SEVERITY[sev]
            print(f"  {label}  →  {counts[sev]} alert(s)")
    print(f"{BOLD}{CYAN}{'═'*60}{RESET}\n")


def save_report(output_path):
    """Save alerts as JSON and plain-text report."""
    os.makedirs(output_path, exist_ok=True)
    now = datetime.now().strftime("%Y%m%d_%H%M%S")

    # JSON
    json_file = os.path.join(output_path, f"alerts_{now}.json")
    with open(json_file, "w") as f:
        json.dump(alerts, f, indent=2)
    print(f"{GREEN}[+] JSON report saved → {json_file}{RESET}")

    # Plain text
    txt_file = os.path.join(output_path, f"alerts_{now}.txt")
    with open(txt_file, "w") as f:
        f.write("SOC LOG PARSER — ALERT REPORT\n")
        f.write(f"Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Total Alerts : {len(alerts)}\n")
        f.write("=" * 70 + "\n\n")

        for a in alerts:
            f.write(f"[{a['severity']}] {a['timestamp']}\n")
            f.write(f"  Source   : {a['source']}\n")
            f.write(f"  Event ID : {a['event_id']}\n")
            f.write(f"  Message  : {a['message']}\n")
            if a["raw"]:
                f.write(f"  Raw      : {a['raw'][:120]}\n")
            f.write("-" * 70 + "\n")

        # Summary
        counts = defaultdict(int)
        for a in alerts:
            counts[a["severity"]] += 1
        f.write("\nSUMMARY\n" + "=" * 70 + "\n")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            if counts[sev]:
                f.write(f"  {sev}: {counts[sev]}\n")

    print(f"{GREEN}[+] Text report saved  → {txt_file}{RESET}")


# ══════════════════════════════════════════════════════════════
#  DEMO MODE  (generates sample log files for testing)
# ══════════════════════════════════════════════════════════════

SAMPLE_SYSLOG = """\
May 10 08:01:12 server sshd[1234]: Failed password for invalid user admin from 192.168.1.105 port 22 ssh2
May 10 08:01:14 server sshd[1234]: Failed password for invalid user admin from 192.168.1.105 port 22 ssh2
May 10 08:01:15 server sshd[1234]: Failed password for invalid user admin from 192.168.1.105 port 22 ssh2
May 10 08:01:16 server sshd[1234]: Failed password for invalid user admin from 192.168.1.105 port 22 ssh2
May 10 08:01:17 server sshd[1234]: Failed password for invalid user admin from 192.168.1.105 port 22 ssh2
May 10 08:02:01 server sshd[1235]: Accepted password for samit from 10.0.0.5 port 22 ssh2
May 10 08:03:44 server sudo: samit : TTY=pts/0 ; PWD=/home/samit ; USER=root ; COMMAND=/bin/bash
May 10 08:05:10 server useradd[2001]: new user: name=hacker, UID=1005
May 10 08:06:00 server sshd[1236]: Invalid user oracle from 203.0.113.77
May 10 08:07:30 server kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.22 DST=10.0.0.1 PROTO=TCP DPT=3389
May 10 08:10:00 server sshd[1240]: session opened for user root by (uid=0)
"""

SAMPLE_WIN_XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<Events>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2024-05-10T08:01:12.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">192.168.1.105</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2024-05-10T08:01:13.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">192.168.1.105</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2024-05-10T08:01:14.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">192.168.1.105</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2024-05-10T08:01:15.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">192.168.1.105</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime="2024-05-10T08:01:16.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">administrator</Data>
    <Data Name="IpAddress">192.168.1.105</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4720</EventID>
    <TimeCreated SystemTime="2024-05-10T08:05:10.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">hacker</Data>
    <Data Name="SubjectUserName">samit</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>4732</EventID>
    <TimeCreated SystemTime="2024-05-10T08:06:00.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="TargetUserName">hacker</Data>
    <Data Name="SubjectUserName">samit</Data>
  </EventData>
</Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1102</EventID>
    <TimeCreated SystemTime="2024-05-10T08:09:00.000Z"/>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="SubjectUserName">hacker</Data>
  </EventData>
</Event>
</Events>
"""


def run_demo():
    """Generate sample files and run parser on them."""
    print(f"{YELLOW}[*] Demo mode — generating sample log files...{RESET}")
    os.makedirs("sample_logs", exist_ok=True)

    syslog_path = "sample_logs/auth.log"
    winlog_path = "sample_logs/security_events.xml"

    with open(syslog_path, "w") as f:
        f.write(SAMPLE_SYSLOG)
    with open(winlog_path, "w") as f:
        f.write(SAMPLE_WIN_XML)

    print(f"{GREEN}[+] Sample logs created in ./sample_logs/{RESET}\n")

    parse_syslog(syslog_path)
    parse_windows_xml(winlog_path)
    print_summary()
    save_report("reports")


# ══════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════

def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="SOC Log Parser & Alert Generator by Samit Pudasaini"
    )
    parser.add_argument("--syslog",  help="Path to Linux auth.log / syslog file")
    parser.add_argument("--winlog",  help="Path to Windows Event Log XML file")
    parser.add_argument("--output",  default="reports", help="Output directory for reports (default: reports)")
    parser.add_argument("--demo",    action="store_true", help="Run demo with sample log files")
    args = parser.parse_args()

    if args.demo or (not args.syslog and not args.winlog):
        run_demo()
        return

    if args.syslog:
        parse_syslog(args.syslog)
    if args.winlog:
        parse_windows_xml(args.winlog)

    print_summary()
    save_report(args.output)


if __name__ == "__main__":
    main()
