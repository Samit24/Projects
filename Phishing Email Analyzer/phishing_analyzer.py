#!/usr/bin/env python3
"""
=============================================================
  Phishing Email Analyzer
  Author  : Samit Pudasaini | Suzeron
  Version : 1.0
  Analyzes .eml files or raw email text for phishing indicators
=============================================================
"""

import re
import os
import json
import argparse
import urllib.parse
from email import policy
from email.parser import BytesParser, Parser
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
║          Phishing Email Analyzer v1.0                   ║
║          Author: Samit Pudasaini | Suzeron              ║
╚══════════════════════════════════════════════════════════╝
{RESET}"""

# ── Risk Score Weights ───────────────────────────────────────
RISK_WEIGHTS = {
    "spoofed_display_name":        20,
    "mismatched_reply_to":         15,
    "suspicious_sender_domain":    15,
    "free_email_domain":           10,
    "urgent_language":             15,
    "credential_request":          20,
    "suspicious_url":              20,
    "url_shortener":               15,
    "ip_based_url":                25,
    "encoded_url":                 15,
    "attachment_dangerous":        25,
    "attachment_double_extension": 20,
    "no_spf":                      10,
    "failed_spf":                  20,
    "failed_dkim":                 20,
    "failed_dmarc":                20,
    "mismatched_from_envelope":    15,
    "html_only_no_plain":          10,
    "excessive_links":             10,
}

# ── Known Indicators ─────────────────────────────────────────
FREE_EMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "aol.com", "mail.com", "protonmail.com", "icloud.com",
    "yandex.com", "gmx.com", "zoho.com", "guerrillamail.com",
    "tempmail.com", "mailinator.com", "sharklasers.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "short.io", "rebrand.ly", "cutt.ly", "is.gd", "buff.ly",
    "tiny.cc", "lnkd.in", "shorturl.at", "rb.gy",
}

DANGEROUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
    ".scr", ".pif", ".com", ".hta", ".msi", ".dll", ".reg",
    ".wsf", ".lnk", ".iso", ".img",
}

DOUBLE_EXT_PATTERN = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|txt|jpg|png)\.(exe|bat|cmd|ps1|vbs|js|scr|hta)$",
    re.IGNORECASE
)

URGENT_KEYWORDS = [
    "urgent", "immediately", "account suspended", "verify now",
    "action required", "click here", "limited time", "expire",
    "unauthorized access", "confirm your", "update your",
    "unusual activity", "security alert", "login attempt",
    "your account", "suspended", "blocked", "compromised",
    "password", "verify your identity", "congratulations you won",
    "claim your prize", "act now", "don't delay", "final notice",
    "last chance", "your information", "billing problem",
]

CREDENTIAL_KEYWORDS = [
    "enter your password", "provide your credentials",
    "username and password", "login details", "sign in below",
    "verify your account", "confirm your email",
    "enter your bank", "credit card number", "ssn",
    "social security", "date of birth", "mother's maiden",
]

# ── Result Store ─────────────────────────────────────────────
findings = []
risk_score = 0


def flag(category, severity, detail):
    global risk_score
    weight = RISK_WEIGHTS.get(category, 5)
    risk_score += weight
    findings.append({
        "category": category,
        "severity": severity,
        "detail":   detail,
        "weight":   weight,
    })
    icons = {"CRITICAL": f"{RED}{BOLD}[!!!]{RESET}", "HIGH": f"{RED}[!!]{RESET}",
             "MEDIUM": f"{YELLOW}[!]{RESET}", "LOW": f"{GREEN}[~]{RESET}"}
    icon = icons.get(severity, "[?]")
    print(f"  {icon}  {WHITE}{detail}{RESET}  {DIM}(+{weight} risk){RESET}")


def ok(message):
    print(f"  {GREEN}[✓]{RESET}  {DIM}{message}{RESET}")


# ══════════════════════════════════════════════════════════════
#  HEADER ANALYSIS
# ══════════════════════════════════════════════════════════════

def analyze_headers(msg):
    print(f"\n{BOLD}{CYAN}── HEADER ANALYSIS ─────────────────────────────────{RESET}")

    from_header  = msg.get("From", "")
    reply_to     = msg.get("Reply-To", "")
    return_path  = msg.get("Return-Path", "")
    subject      = msg.get("Subject", "")
    received     = msg.get_all("Received") or []
    auth_results = msg.get("Authentication-Results", "")

    print(f"  {DIM}From       : {from_header}{RESET}")
    print(f"  {DIM}Reply-To   : {reply_to or 'Not set'}{RESET}")
    print(f"  {DIM}Return-Path: {return_path or 'Not set'}{RESET}")
    print(f"  {DIM}Subject    : {subject}{RESET}")

    # Extract sender domain
    from_email_match = re.search(r"[\w.+-]+@([\w.-]+)", from_header)
    from_domain = from_email_match.group(1).lower() if from_email_match else ""

    # Display name vs email mismatch
    display_match = re.match(r'^"?([^"<]+)"?\s*<', from_header)
    if display_match:
        display_name = display_match.group(1).strip().lower()
        known_brands = ["paypal", "amazon", "microsoft", "apple", "google",
                        "netflix", "facebook", "bank", "chase", "wells fargo",
                        "irs", "fedex", "ups", "dhl"]
        for brand in known_brands:
            if brand in display_name and brand not in from_domain:
                flag("spoofed_display_name", "HIGH",
                     f"Display name '{display_match.group(1).strip()}' doesn't match sender domain '{from_domain}'")
                break
        else:
            ok(f"Display name seems consistent with sender domain")
    
    # Free email domain
    if from_domain in FREE_EMAIL_DOMAINS:
        flag("free_email_domain", "MEDIUM",
             f"Sender uses free email domain: {from_domain}")
    else:
        ok(f"Sender domain is not a known free provider: {from_domain}")

    # Reply-To mismatch
    if reply_to:
        reply_match = re.search(r"[\w.+-]+@([\w.-]+)", reply_to)
        reply_domain = reply_match.group(1).lower() if reply_match else ""
        if reply_domain and reply_domain != from_domain:
            flag("mismatched_reply_to", "HIGH",
                 f"Reply-To domain '{reply_domain}' differs from From domain '{from_domain}'")
        else:
            ok("Reply-To matches sender domain")

    # SPF / DKIM / DMARC from Authentication-Results
    if auth_results:
        if "spf=fail" in auth_results.lower():
            flag("failed_spf", "HIGH", "SPF check FAILED — sender not authorized for this domain")
        elif "spf=pass" in auth_results.lower():
            ok("SPF passed")
        else:
            flag("no_spf", "LOW", "SPF result not found in headers")

        if "dkim=fail" in auth_results.lower():
            flag("failed_dkim", "HIGH", "DKIM signature FAILED — email may be tampered")
        elif "dkim=pass" in auth_results.lower():
            ok("DKIM passed")

        if "dmarc=fail" in auth_results.lower():
            flag("failed_dmarc", "HIGH", "DMARC check FAILED")
        elif "dmarc=pass" in auth_results.lower():
            ok("DMARC passed")
    else:
        flag("no_spf", "LOW", "No Authentication-Results header found")

    # Subject urgency
    subject_lower = subject.lower()
    matched_urgent = [kw for kw in URGENT_KEYWORDS if kw in subject_lower]
    if matched_urgent:
        flag("urgent_language", "MEDIUM",
             f"Urgent/manipulative language in subject: {', '.join(matched_urgent[:3])}")
    else:
        ok("No urgent keywords detected in subject")

    return from_domain


# ══════════════════════════════════════════════════════════════
#  BODY ANALYSIS
# ══════════════════════════════════════════════════════════════

def extract_urls(text):
    url_pattern = re.compile(
        r'https?://[^\s<>"\')\]]+|www\.[^\s<>"\')\]]+',
        re.IGNORECASE
    )
    return url_pattern.findall(text)


def analyze_body(msg):
    print(f"\n{BOLD}{CYAN}── BODY ANALYSIS ───────────────────────────────────{RESET}")

    plain_body = ""
    html_body  = ""

    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                try:
                    plain_body += part.get_payload(decode=True).decode("utf-8", errors="ignore")
                except Exception:
                    pass
            elif ct == "text/html":
                try:
                    html_body += part.get_payload(decode=True).decode("utf-8", errors="ignore")
                except Exception:
                    pass
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                body = payload.decode("utf-8", errors="ignore")
                if "<html" in body.lower():
                    html_body = body
                else:
                    plain_body = body
        except Exception:
            pass

    full_text = plain_body + " " + re.sub(r"<[^>]+>", " ", html_body)
    full_text_lower = full_text.lower()

    # HTML only
    if html_body and not plain_body:
        flag("html_only_no_plain", "LOW",
             "Email has HTML body but no plain-text alternative (common phishing pattern)")
    else:
        ok("Email has plain-text body")

    # Urgent language in body
    matched = [kw for kw in URGENT_KEYWORDS if kw in full_text_lower]
    if matched:
        flag("urgent_language", "MEDIUM",
             f"Urgent language in body: {', '.join(matched[:4])}")
    else:
        ok("No urgent keywords in body")

    # Credential harvesting keywords
    cred_matched = [kw for kw in CREDENTIAL_KEYWORDS if kw in full_text_lower]
    if cred_matched:
        flag("credential_request", "CRITICAL",
             f"Credential harvesting language detected: {', '.join(cred_matched[:3])}")
    else:
        ok("No credential harvesting keywords found")

    # URL extraction and analysis
    all_urls = extract_urls(full_text)
    # Also extract from href attributes
    href_urls = re.findall(r'href=["\']([^"\']+)["\']', html_body, re.IGNORECASE)
    all_urls  = list(set(all_urls + href_urls))

    print(f"\n  {DIM}URLs found: {len(all_urls)}{RESET}")

    if len(all_urls) > 10:
        flag("excessive_links", "MEDIUM",
             f"Excessive number of URLs in email: {len(all_urls)}")

    suspicious_urls = []
    for url in all_urls:
        analyze_url(url, suspicious_urls)

    return suspicious_urls


def analyze_url(url, suspicious_list):
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower().replace("www.", "")
    except Exception:
        return

    # URL shortener
    if any(short in domain for short in URL_SHORTENERS):
        flag("url_shortener", "HIGH",
             f"URL shortener detected (hides real destination): {url[:80]}")
        suspicious_list.append(url)
        return

    # IP-based URL
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?$", domain):
        flag("ip_based_url", "CRITICAL",
             f"IP-based URL (no domain name — highly suspicious): {url[:80]}")
        suspicious_list.append(url)
        return

    # Encoded / obfuscated URL
    if "%" in url or url.count(".") > 5:
        flag("encoded_url", "MEDIUM",
             f"URL appears encoded or obfuscated: {url[:80]}")
        suspicious_list.append(url)
        return

    # Suspicious TLDs or keywords in domain
    suspicious_patterns = [
        r"login", r"secure", r"verify", r"update", r"account",
        r"banking", r"paypal", r"amazon", r"microsoft", r"apple",
        r"signin", r"confirm", r"password", r"billing",
    ]
    for pat in suspicious_patterns:
        if re.search(pat, domain, re.IGNORECASE):
            flag("suspicious_url", "HIGH",
                 f"URL contains suspicious keyword '{pat}': {url[:80]}")
            suspicious_list.append(url)
            return


# ══════════════════════════════════════════════════════════════
#  ATTACHMENT ANALYSIS
# ══════════════════════════════════════════════════════════════

def analyze_attachments(msg):
    print(f"\n{BOLD}{CYAN}── ATTACHMENT ANALYSIS ─────────────────────────────{RESET}")

    found_any = False
    for part in msg.walk():
        filename = part.get_filename()
        if not filename:
            continue

        found_any = True
        print(f"  {DIM}Attachment: {filename}{RESET}")

        _, ext = os.path.splitext(filename.lower())

        if ext in DANGEROUS_EXTENSIONS:
            flag("attachment_dangerous", "CRITICAL",
                 f"Dangerous attachment type: '{filename}' ({ext})")

        if DOUBLE_EXT_PATTERN.search(filename):
            flag("attachment_double_extension", "CRITICAL",
                 f"Double extension detected (masquerading): '{filename}'")

        content_type = part.get_content_type()
        if content_type in ("application/octet-stream",) and ext not in DANGEROUS_EXTENSIONS:
            flag("attachment_dangerous", "MEDIUM",
                 f"Unknown binary attachment: '{filename}'")

    if not found_any:
        ok("No attachments found")


# ══════════════════════════════════════════════════════════════
#  VERDICT & REPORT
# ══════════════════════════════════════════════════════════════

def print_verdict():
    print(f"\n{BOLD}{CYAN}{'═'*60}{RESET}")
    print(f"{BOLD}  PHISHING ANALYSIS VERDICT{RESET}")
    print(f"{BOLD}{CYAN}{'═'*60}{RESET}")
    print(f"  Total Risk Score : {BOLD}{risk_score}{RESET} / 200+")

    if risk_score >= 80:
        verdict = f"{RED}{BOLD}PHISHING — HIGH CONFIDENCE{RESET}"
    elif risk_score >= 50:
        verdict = f"{RED}LIKELY PHISHING{RESET}"
    elif risk_score >= 25:
        verdict = f"{YELLOW}SUSPICIOUS — REVIEW CAREFULLY{RESET}"
    else:
        verdict = f"{GREEN}LIKELY LEGITIMATE{RESET}"

    print(f"  Verdict          : {verdict}")
    print(f"\n  Indicators Found ({len(findings)}):")
    for f_ in findings:
        sev_colors = {"CRITICAL": RED+BOLD, "HIGH": RED, "MEDIUM": YELLOW, "LOW": GREEN}
        col = sev_colors.get(f_["severity"], WHITE)
        print(f"    {col}[{f_['severity']}]{RESET} {f_['detail'][:70]}")

    print(f"{BOLD}{CYAN}{'═'*60}{RESET}\n")

    return verdict


def save_report(email_file, output_dir):
    os.makedirs(output_dir, exist_ok=True)
    now  = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.splitext(os.path.basename(email_file))[0]

    # Verdict text
    if risk_score >= 80:
        verdict_text = "PHISHING — HIGH CONFIDENCE"
    elif risk_score >= 50:
        verdict_text = "LIKELY PHISHING"
    elif risk_score >= 25:
        verdict_text = "SUSPICIOUS"
    else:
        verdict_text = "LIKELY LEGITIMATE"

    report = {
        "generated":    datetime.now().isoformat(),
        "analyzed_file": email_file,
        "risk_score":   risk_score,
        "verdict":      verdict_text,
        "findings":     findings,
    }

    # JSON
    json_path = os.path.join(output_dir, f"phishing_{base}_{now}.json")
    with open(json_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"{GREEN}[+] JSON report → {json_path}{RESET}")

    # Text
    txt_path = os.path.join(output_dir, f"phishing_{base}_{now}.txt")
    with open(txt_path, "w") as f:
        f.write("PHISHING EMAIL ANALYSIS REPORT\n")
        f.write(f"Generated   : {report['generated']}\n")
        f.write(f"File        : {email_file}\n")
        f.write(f"Risk Score  : {risk_score}\n")
        f.write(f"Verdict     : {verdict_text}\n")
        f.write("=" * 70 + "\n\n")
        f.write("INDICATORS FOUND:\n\n")
        for fi in findings:
            f.write(f"[{fi['severity']}] {fi['category']}\n")
            f.write(f"  {fi['detail']}\n")
            f.write(f"  Risk Weight: +{fi['weight']}\n\n")
        f.write("=" * 70 + "\n")
        f.write("ANALYST NOTES:\n")
        f.write("  - Forward suspicious emails to your security team\n")
        f.write("  - Do NOT click links or open attachments from flagged emails\n")
        f.write("  - Block sender domain at email gateway if confirmed phishing\n")

    print(f"{GREEN}[+] Text report → {txt_path}{RESET}")


# ══════════════════════════════════════════════════════════════
#  DEMO SAMPLE EMAIL
# ══════════════════════════════════════════════════════════════

SAMPLE_EML = """\
From: "PayPal Security" <security-alert@paypa1-verify.com>
To: victim@example.com
Reply-To: harvester@gmail.com
Subject: URGENT: Your PayPal Account Has Been Suspended - Verify Immediately
Date: Thu, 14 May 2024 09:00:00 +0000
MIME-Version: 1.0
Authentication-Results: mx.example.com;
   spf=fail (sender not permitted) smtp.mailfrom=paypa1-verify.com;
   dkim=fail header.d=paypa1-verify.com;
   dmarc=fail action=none header.from=paypa1-verify.com
Content-Type: text/html; charset=UTF-8

<html>
<body>
<p>Dear Valued Customer,</p>
<p>We have detected <strong>unauthorized access</strong> to your PayPal account.
Your account has been <strong>suspended</strong> due to unusual activity.</p>
<p>You must <strong>verify your identity immediately</strong> to restore access.
Action required within 24 hours or your account will be permanently closed.</p>
<p>Please enter your username and password to confirm your account:</p>
<a href="http://192.168.99.1/paypal-login/verify?token=abc123%20encoded">
  Click Here to Verify Your Account
</a>
<br>
<a href="https://bit.ly/3xPhish1">Update Your Billing Information</a>
<br>
<a href="https://secure-paypal-login.paypa1-verify.com/confirm">Confirm Now</a>
</body>
</html>
"""


def run_demo():
    print(f"{YELLOW}[*] Demo mode — generating sample phishing email...{RESET}")
    os.makedirs("sample_emails", exist_ok=True)
    eml_path = "sample_emails/suspicious.eml"
    with open(eml_path, "w") as f:
        f.write(SAMPLE_EML)
    print(f"{GREEN}[+] Sample email saved: {eml_path}{RESET}\n")
    analyze_file(eml_path, "reports")


def analyze_file(filepath, output_dir):
    try:
        with open(filepath, "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f)
    except Exception:
        # Fallback to string parser
        with open(filepath, "r", errors="ignore") as f:
            msg = Parser(policy=policy.default).parsestr(f.read())

    print(f"\n{BOLD}Analyzing: {filepath}{RESET}")
    analyze_headers(msg)
    analyze_body(msg)
    analyze_attachments(msg)
    print_verdict()
    save_report(filepath, output_dir)


# ══════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(
        description="Phishing Email Analyzer by Samit Pudasaini"
    )
    parser.add_argument("--email",  help="Path to .eml file to analyze")
    parser.add_argument("--output", default="reports", help="Output directory (default: reports)")
    parser.add_argument("--demo",   action="store_true", help="Run with sample phishing email")
    args = parser.parse_args()

    if args.demo or not args.email:
        run_demo()
    else:
        analyze_file(args.email, args.output)


if __name__ == "__main__":
    main()
