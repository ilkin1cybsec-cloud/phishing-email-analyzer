# Intermediate Phishing Email Analyzer

## Project Overview

This project is a Python-based phishing email analyzer for a SOC Analyst portfolio. It reads sample `.eml` email files, extracts email metadata, analyzes phishing indicators, checks authentication results, extracts URLs and attachments, assigns a risk score, maps findings to MITRE ATT&CK, and generates an analyst-ready investigation report.

All sample emails use safe fake domains and defanged URLs. No real malicious links are included.

## Skills Demonstrated

- Email header analysis
- SPF, DKIM, and DMARC review
- Sender and Reply-To mismatch detection
- URL extraction and phishing indicator analysis
- Attachment name and extension review
- Risk scoring and severity classification
- MITRE ATT&CK mapping
- Python security automation
- SOC investigation reporting

## Tools Used

- Python 3
- Python `email` standard library
- JSON
- Markdown
- Sample `.eml` email files
- MITRE ATT&CK framework

## Folder Structure

```text
phishing-email-analyzer/
|-- README.md
|-- requirements.txt
|-- .gitignore
|-- data/
|   |-- benign_newsletter_example.eml
|   |-- credential_harvest_example.eml
|   |-- invoice_attachment_example.eml
|-- mappings/
|   |-- mitre_mapping.json
|-- reports/
|   |-- phishing_analysis_report.md
|   |-- phishing_analysis_report.pdf
|-- src/
|   |-- main.py
|   |-- analyzer.py
|   |-- export_pdf.py
|-- screenshots/
|   |-- .gitkeep
```

## Sample Email Fields

The analyzer extracts:

- sender
- recipient
- subject
- date
- reply-to
- return-path
- message-id
- authentication-results
- email body
- URLs
- attachments

## Detection Logic

The analyzer checks for common phishing indicators:

- SPF, DKIM, or DMARC failure
- missing or weak authentication results
- sender and Reply-To domain mismatch
- suspicious URL keywords such as `login`, `verify`, `reset`, `password`, or `account`
- risky attachment extensions such as `.exe`, `.js`, `.ps1`, `.xlsm`, or `.docm`
- social engineering language such as urgency, password reset, account verification, or invoices

## Severity Scoring

The script assigns a score from 0 to 100.

| Score Range | Severity |
|---|---|
| 90-100 | Critical |
| 70-89 | High |
| 40-69 | Medium |
| 0-39 | Low |

Higher scores are assigned when multiple suspicious indicators appear in the same email.

## MITRE ATT&CK Mapping

The project maps phishing indicators to MITRE ATT&CK techniques.

| Indicator Type | Tactic | Technique |
|---|---|---|
| Phishing email | Initial Access | T1566 Phishing |
| Link in email | Initial Access | T1566.002 Spearphishing Link |
| Attachment in email | Initial Access | T1566.001 Spearphishing Attachment |
| Risky attachment | Execution | T1204.002 User Execution: Malicious File |
| Credential harvesting theme | Credential Access | T1556 Modify Authentication Process |

## How To Run

From the project folder, run:

```bash
python src/main.py
```

This analyzes all `.eml` files in the `data` folder.

To analyze one email:

```bash
python src/main.py --email data/credential_harvest_example.eml
```

To export the Markdown report to PDF:

```bash
python src/export_pdf.py
```

## Output

The analyzer creates:

```text
reports/phishing_analysis_report.md
reports/phishing_analysis_report.pdf
```

## Sample Output

```text
### Finding 1: Urgent: Password Expiration Notice

- Sender: IT Support <it-support@company-security.example>
- Reply-To: Support Desk <helpdesk-reset@example-login.test>
- SPF: fail
- DKIM: none
- DMARC: fail
- Sender/Reply-To Mismatch: True
- Risk Score: 100/100
- Severity: Critical
- MITRE ATT&CK: Initial Access - T1566 Phishing
- Recommended Action: Escalate immediately, block indicators, quarantine the email, and check whether the user interacted.
```

## Possible Future Improvements

- Add HTML body parsing
- Add CSV export
- Add screenshot-safe URL defanging
- Add threat intelligence enrichment
- Add YARA-style attachment checks
- Add a Streamlit dashboard
