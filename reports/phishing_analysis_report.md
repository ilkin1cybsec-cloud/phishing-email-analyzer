# Phishing Email Analysis Report

Generated: 2026-06-22 19:26:49 UTC

## Executive Summary

- Emails analyzed: 3
- Critical: 1
- High: 0
- Medium: 1
- Low: 1

## Email Findings

### Finding 1: Monthly Security Awareness Newsletter

- File: benign_newsletter_example.eml
- Sender: Security Training <newsletter@training.example>
- Recipient: Riley Patel <r.patel@example.com>
- Date: Mon, 22 Jun 2026 13:05:18 -0400
- Reply-To: Security Training <newsletter@training.example>
- Return-Path: <newsletter@training.example>
- Message-ID: <20260622130518.3003@training.example>
- Authentication-Results: mail.example.com; spf=pass smtp.mailfrom=training.example; dkim=pass header.d=training.example; dmarc=pass header.from=training.example
- SPF: pass
- DKIM: pass
- DMARC: pass
- Sender/Reply-To Mismatch: False
- URLs: hxxps://training.example/security-awareness
- Attachments: None
- Risk Score: 0/100
- Severity: Low
- Indicators: No major indicators
- Recommended Action: Document the message as low risk unless additional evidence appears.

#### MITRE ATT&CK Mapping

- No MITRE mapping triggered

#### Body Preview

Hello Riley,

This month's security awareness newsletter includes tips for reporting suspicious emails and using strong passwords.

Read the safe training page here:

hxxps://training.example/security-awareness

Regards,
Security Training Team

### Finding 2: Urgent: Password Expiration Notice

- File: credential_harvest_example.eml
- Sender: IT Support <it-support@company-security.example>
- Recipient: Jordan Smith <j.smith@example.com>
- Date: Mon, 22 Jun 2026 09:14:22 -0400
- Reply-To: Support Desk <helpdesk-reset@example-login.test>
- Return-Path: <bounce@security-update.example>
- Message-ID: <20260622091422.1001@company-security.example>
- Authentication-Results: mail.example.com; spf=fail smtp.mailfrom=security-update.example; dkim=none; dmarc=fail header.from=company-security.example
- SPF: fail
- DKIM: none
- DMARC: fail
- Sender/Reply-To Mismatch: True
- URLs: hxxps://login-company-security.example.verify-login.test/reset
- Attachments: Password_Reset_Instructions.pdf
- Risk Score: 100/100
- Severity: Critical
- Indicators: SPF failed, DKIM missing or none, DMARC failed, sender and reply-to domain mismatch, suspicious URL indicators, social engineering language, credential harvesting theme, multiple high-risk phishing indicators
- Recommended Action: Escalate immediately, block indicators, quarantine the email, and check whether the user interacted.

#### MITRE ATT&CK Mapping

- Initial Access - T1566 Phishing
- Initial Access - T1566.002 Phishing: Spearphishing Link
- Credential Access - T1556 Modify Authentication Process

#### Body Preview

Hello Jordan,

Your company password will expire today. To avoid losing access, verify your account using the secure portal below:

hxxps://login-company-security.example.verify-login.test/reset

If you do not complete this action, your mailbox access may be suspended.

Regards,
IT Support

### Finding 3: Overdue Invoice Attached

- File: invoice_attachment_example.eml
- Sender: Vendor Billing <billing@vendor-invoices.example>
- Recipient: Finance Team <finance@example.com>
- Date: Mon, 22 Jun 2026 10:37:41 -0400
- Reply-To: Accounts Payable <payments@example-vendor.test>
- Return-Path: <billing@vendor-invoices.example>
- Message-ID: <20260622103741.2002@vendor-invoices.example>
- Authentication-Results: mail.example.com; spf=pass smtp.mailfrom=vendor-invoices.example; dkim=pass header.d=vendor-invoices.example; dmarc=pass header.from=vendor-invoices.example
- SPF: pass
- DKIM: pass
- DMARC: pass
- Sender/Reply-To Mismatch: True
- URLs: hxxps://vendor-invoices.example/customer/invoice/2026-4451
- Attachments: Invoice_June_2026.xlsm
- Risk Score: 65/100
- Severity: Medium
- Indicators: sender and reply-to domain mismatch, risky attachment extension, social engineering language
- Recommended Action: Review the email manually, validate sender legitimacy, and monitor for similar messages.

#### MITRE ATT&CK Mapping

- Initial Access - T1566 Phishing
- Initial Access - T1566.001 Phishing: Spearphishing Attachment
- Execution - T1204.002 User Execution: Malicious File

#### Body Preview

Hello,

Please review the attached invoice and process payment by the end of the day.

You can also view the invoice portal here:

hxxps://vendor-invoices.example/customer/invoice/2026-4451

Thank you,
Vendor Billing
