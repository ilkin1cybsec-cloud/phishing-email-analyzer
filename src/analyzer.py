"""
Intermediate Phishing Email Analyzer

This script reads sample .eml files, extracts email metadata, analyzes common
phishing indicators, maps findings to MITRE ATT&CK, and writes an analyst-ready
investigation report.
"""

import argparse
import json
import re
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
MITRE_FILE = PROJECT_ROOT / "mappings" / "mitre_mapping.json"
REPORTS_DIR = PROJECT_ROOT / "reports"
DEFAULT_REPORT = REPORTS_DIR / "phishing_analysis_report.md"


URL_PATTERN = re.compile(r"\b(?:https?|hxxps?)://[^\s<>\"']+", re.IGNORECASE)
SUSPICIOUS_URL_KEYWORDS = [
    "login",
    "verify",
    "reset",
    "secure",
    "password",
    "account",
    "update",
]
RISKY_ATTACHMENT_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".js",
    ".vbs",
    ".ps1",
    ".hta",
    ".iso",
    ".img",
    ".xlsm",
    ".docm",
}


def load_mitre_mapping(mapping_file):
    """Load MITRE ATT&CK mapping details from JSON."""
    with mapping_file.open(mode="r", encoding="utf-8") as file:
        return json.load(file)


def load_email(eml_file):
    """Parse a .eml file using Python's built-in email parser."""
    with eml_file.open(mode="rb") as file:
        return BytesParser(policy=policy.default).parse(file)


def get_header(message, header_name):
    """Return a clean header value or a dash when the header is missing."""
    value = message.get(header_name)
    return str(value) if value else "-"


def extract_body(message):
    """Extract readable text from the email body."""
    body_parts = []

    if message.is_multipart():
        for part in message.walk():
            content_type = part.get_content_type()
            disposition = part.get_content_disposition()

            # Skip attachments when extracting the message body.
            if disposition == "attachment":
                continue

            if content_type == "text/plain":
                body_parts.append(part.get_content())
    else:
        body_parts.append(message.get_content())

    return "\n".join(body_parts).strip()


def extract_attachments(message):
    """Return a list of attachment names found in the email."""
    attachments = []

    for part in message.walk():
        filename = part.get_filename()
        if filename:
            attachments.append(filename)

    return attachments


def extract_urls(body):
    """Extract normal and defanged URLs from the email body."""
    return URL_PATTERN.findall(body)


def parse_authentication_results(authentication_results):
    """Analyze SPF, DKIM, and DMARC results if the header is available."""
    auth_lower = authentication_results.lower()

    results = {
        "spf": "not found",
        "dkim": "not found",
        "dmarc": "not found",
    }

    for control in results:
        if f"{control}=pass" in auth_lower:
            results[control] = "pass"
        elif f"{control}=fail" in auth_lower:
            results[control] = "fail"
        elif f"{control}=none" in auth_lower:
            results[control] = "none"

    return results


def extract_domain(address_value):
    """Extract a rough domain from an email address header."""
    match = re.search(r"@([A-Za-z0-9.-]+)", address_value)
    return match.group(1).lower() if match else "-"


def detect_sender_reply_to_mismatch(sender, reply_to):
    """Check whether the From domain and Reply-To domain are different."""
    sender_domain = extract_domain(sender)
    reply_to_domain = extract_domain(reply_to)

    if sender_domain == "-" or reply_to_domain == "-":
        return False

    return sender_domain != reply_to_domain


def analyze_urls(urls):
    """Flag URLs that contain common phishing keywords or defanged protocols."""
    findings = []

    for url in urls:
        url_lower = url.lower()
        reasons = []

        for keyword in SUSPICIOUS_URL_KEYWORDS:
            if keyword in url_lower:
                reasons.append(f"keyword:{keyword}")

        if reasons:
            findings.append({"url": url, "reasons": reasons})

    return findings


def analyze_attachments(attachments):
    """Flag risky attachment file extensions."""
    findings = []

    for attachment in attachments:
        extension = Path(attachment).suffix.lower()

        if extension in RISKY_ATTACHMENT_EXTENSIONS:
            findings.append(
                {
                    "file_name": attachment,
                    "extension": extension,
                    "reason": "risky attachment extension",
                }
            )

    return findings


def score_email(auth_results, mismatch, suspicious_urls, risky_attachments, body):
    """
    Assign a phishing risk score and severity.

    The scoring is intentionally rule-based so the logic stays readable and
    easy to maintain.
    """
    score = 0
    indicators = []
    body_lower = body.lower()

    for control in ("spf", "dkim", "dmarc"):
        if auth_results[control] == "fail":
            score += 15
            indicators.append(f"{control.upper()} failed")
        elif auth_results[control] == "none":
            score += 5
            indicators.append(f"{control.upper()} missing or none")

    if mismatch:
        score += 20
        indicators.append("sender and reply-to domain mismatch")

    if suspicious_urls:
        score += 15 + (5 * len(suspicious_urls))
        indicators.append("suspicious URL indicators")

    if risky_attachments:
        score += 25 + (10 * len(risky_attachments))
        indicators.append("risky attachment extension")

    if any(keyword in body_lower for keyword in ("password", "urgent", "verify", "suspended", "invoice")):
        social_engineering_phrases = [
            "password will expire",
            "verify your account",
            "mailbox access may be suspended",
            "overdue invoice",
            "process payment",
            "end of the day",
        ]

        if any(phrase in body_lower for phrase in social_engineering_phrases):
            score += 10
            indicators.append("social engineering language")

    if "password will expire" in body_lower or "verify your account" in body_lower:
        indicators.append("credential harvesting theme")

    if auth_results["spf"] == "fail" and auth_results["dmarc"] == "fail" and mismatch and suspicious_urls:
        score += 15
        indicators.append("multiple high-risk phishing indicators")

    score = min(score, 100)

    if score >= 90:
        severity = "Critical"
    elif score >= 70:
        severity = "High"
    elif score >= 40:
        severity = "Medium"
    else:
        severity = "Low"

    return score, severity, indicators


def map_findings_to_mitre(indicators, suspicious_urls, risky_attachments, mitre_mapping):
    """Map phishing indicators to MITRE ATT&CK entries."""
    mappings = []

    if indicators:
        mappings.append(mitre_mapping["phishing_email"])

    if suspicious_urls:
        mappings.append(mitre_mapping["link_in_email"])

    if risky_attachments:
        mappings.append(mitre_mapping["attachment_in_email"])
        mappings.append(mitre_mapping["malicious_attachment"])

    if any("credential" in indicator.lower() or "password" in indicator.lower() for indicator in indicators):
        mappings.append(mitre_mapping["credential_harvesting"])

    # Remove duplicates while preserving order.
    unique_mappings = []
    seen = set()
    for mapping in mappings:
        key = (mapping["tactic"], mapping["technique_id"], mapping["technique"])
        if key not in seen:
            unique_mappings.append(mapping)
            seen.add(key)

    return unique_mappings


def analyze_email_file(eml_file, mitre_mapping):
    """Run the full analysis workflow for one .eml file."""
    message = load_email(eml_file)
    body = extract_body(message)
    urls = extract_urls(body)
    attachments = extract_attachments(message)

    metadata = {
        "file_name": eml_file.name,
        "sender": get_header(message, "From"),
        "recipient": get_header(message, "To"),
        "subject": get_header(message, "Subject"),
        "date": get_header(message, "Date"),
        "reply_to": get_header(message, "Reply-To"),
        "return_path": get_header(message, "Return-Path"),
        "message_id": get_header(message, "Message-ID"),
        "authentication_results": get_header(message, "Authentication-Results"),
    }

    auth_results = parse_authentication_results(metadata["authentication_results"])
    mismatch = detect_sender_reply_to_mismatch(metadata["sender"], metadata["reply_to"])
    suspicious_urls = analyze_urls(urls)
    risky_attachments = analyze_attachments(attachments)
    score, severity, indicators = score_email(auth_results, mismatch, suspicious_urls, risky_attachments, body)
    mitre_matches = map_findings_to_mitre(indicators, suspicious_urls, risky_attachments, mitre_mapping)

    return {
        "metadata": metadata,
        "body": body,
        "urls": urls,
        "attachments": attachments,
        "auth_results": auth_results,
        "sender_reply_to_mismatch": mismatch,
        "suspicious_urls": suspicious_urls,
        "risky_attachments": risky_attachments,
        "score": score,
        "severity": severity,
        "indicators": indicators,
        "mitre_matches": mitre_matches,
        "recommendation": build_recommendation(severity),
    }


def build_recommendation(severity):
    """Create a short analyst recommendation based on risk severity."""
    if severity == "Critical":
        return "Escalate immediately, block indicators, quarantine the email, and check whether the user interacted."
    if severity == "High":
        return "Prioritize investigation, review headers and URLs, and consider blocking sender or indicators."
    if severity == "Medium":
        return "Review the email manually, validate sender legitimacy, and monitor for similar messages."
    return "Document the message as low risk unless additional evidence appears."


def create_report(results):
    """Create a Markdown report for all analyzed email samples."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}

    for result in results:
        severity_counts[result["severity"]] += 1

    lines = [
        "# Phishing Email Analysis Report",
        "",
        f"Generated: {generated_at}",
        "",
        "## Executive Summary",
        "",
        f"- Emails analyzed: {len(results)}",
        f"- Critical: {severity_counts['Critical']}",
        f"- High: {severity_counts['High']}",
        f"- Medium: {severity_counts['Medium']}",
        f"- Low: {severity_counts['Low']}",
        "",
        "## Email Findings",
        "",
    ]

    for index, result in enumerate(results, start=1):
        metadata = result["metadata"]
        lines.extend(
            [
                f"### Finding {index}: {metadata['subject']}",
                "",
                f"- File: {metadata['file_name']}",
                f"- Sender: {metadata['sender']}",
                f"- Recipient: {metadata['recipient']}",
                f"- Date: {metadata['date']}",
                f"- Reply-To: {metadata['reply_to']}",
                f"- Return-Path: {metadata['return_path']}",
                f"- Message-ID: {metadata['message_id']}",
                f"- Authentication-Results: {metadata['authentication_results']}",
                f"- SPF: {result['auth_results']['spf']}",
                f"- DKIM: {result['auth_results']['dkim']}",
                f"- DMARC: {result['auth_results']['dmarc']}",
                f"- Sender/Reply-To Mismatch: {result['sender_reply_to_mismatch']}",
                f"- URLs: {', '.join(result['urls']) if result['urls'] else 'None'}",
                f"- Attachments: {', '.join(result['attachments']) if result['attachments'] else 'None'}",
                f"- Risk Score: {result['score']}/100",
                f"- Severity: {result['severity']}",
                f"- Indicators: {', '.join(result['indicators']) if result['indicators'] else 'No major indicators'}",
                f"- Recommended Action: {result['recommendation']}",
                "",
                "#### MITRE ATT&CK Mapping",
                "",
            ]
        )

        if result["mitre_matches"]:
            for mapping in result["mitre_matches"]:
                lines.append(f"- {mapping['tactic']} - {mapping['technique_id']} {mapping['technique']}")
        else:
            lines.append("- No MITRE mapping triggered")

        lines.extend(["", "#### Body Preview", "", result["body"][:500], ""])

    return "\n".join(lines)


def save_report(report_text, report_file):
    """Write the Markdown report to disk."""
    report_file.parent.mkdir(parents=True, exist_ok=True)
    report_file.write_text(report_text, encoding="utf-8")


def parse_arguments():
    """Read optional command-line arguments."""
    parser = argparse.ArgumentParser(description="Analyze sample .eml files for phishing indicators.")
    parser.add_argument(
        "--email",
        type=Path,
        help="Optional path to a single .eml file. If omitted, all files in data are analyzed.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_REPORT,
        help="Path for the Markdown report output.",
    )
    return parser.parse_args()


def main():
    """Run the phishing email analyzer."""
    args = parse_arguments()
    mitre_mapping = load_mitre_mapping(MITRE_FILE)

    if args.email:
        email_files = [args.email]
    else:
        email_files = sorted(DATA_DIR.glob("*.eml"))

    results = [analyze_email_file(email_file, mitre_mapping) for email_file in email_files]
    report_text = create_report(results)
    save_report(report_text, args.output)

    print(f"Analysis complete. Report created: {args.output}")


if __name__ == "__main__":
    main()
