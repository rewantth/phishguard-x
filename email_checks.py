"""Email body and subject analysis rules."""

from __future__ import annotations

import re

from constants import (
    ATTACHMENT_LURE_PATTERNS,
    AUTHORITY_IMPERSONATION_PATTERNS,
    CREDENTIAL_PATTERNS,
    FEAR_PATTERNS,
    FINANCIAL_PATTERNS,
    SCAMLIKE_PATTERNS,
    SUSPICIOUS_GREETING_PATTERNS,
    URGENCY_PATTERNS,
)
from utils import build_finding, count_uppercase_ratio, has_weird_capitalization, match_phrases, summarize_list


def analyze_email_content(subject: str, body: str) -> dict[str, object]:
    combined_text = " ".join(part for part in [subject, body] if part).strip()
    findings = []

    urgency_hits = match_phrases(combined_text, URGENCY_PATTERNS)
    fear_hits = match_phrases(combined_text, FEAR_PATTERNS)
    credential_hits = match_phrases(combined_text, CREDENTIAL_PATTERNS)
    financial_hits = match_phrases(combined_text, FINANCIAL_PATTERNS)
    greeting_hits = match_phrases(body[:320], SUSPICIOUS_GREETING_PATTERNS)
    authority_hits = match_phrases(combined_text, AUTHORITY_IMPERSONATION_PATTERNS)
    scam_hits = match_phrases(combined_text, SCAMLIKE_PATTERNS)
    attachment_hits = match_phrases(combined_text, ATTACHMENT_LURE_PATTERNS)

    suspicious_phrases = []
    suspicious_phrases.extend(urgency_hits)
    suspicious_phrases.extend(fear_hits)
    suspicious_phrases.extend(credential_hits)
    suspicious_phrases.extend(financial_hits)
    suspicious_phrases.extend(scam_hits)

    if urgency_hits or fear_hits:
        evidence = summarize_list(urgency_hits + fear_hits)
        findings.append(
            build_finding(
                rule_id="MSG-URGENT-001",
                title="Urgency and pressure language detected",
                category="message_manipulation_risk",
                severity="high" if len(urgency_hits + fear_hits) >= 3 else "medium",
                score_contribution=12 + min(6, len(urgency_hits + fear_hits) * 2),
                explanation=(
                    "The message uses urgency, time pressure, or fear-based consequences that are commonly "
                    "used in phishing to reduce scrutiny and accelerate clicks."
                ),
                evidence=evidence,
                affected_input="email_subject,email_body",
                remediation="Verify the request through a trusted channel before responding or clicking links.",
                confidence=0.9,
            )
        )

    if credential_hits:
        findings.append(
            build_finding(
                rule_id="MSG-CRED-002",
                title="Credential harvesting language observed",
                category="credential_harvesting_risk",
                severity="critical" if len(credential_hits) >= 2 else "high",
                score_contribution=18 + min(8, len(credential_hits) * 3),
                explanation=(
                    "The email asks for passwords, OTPs, MFA codes, or identity verification in a way that "
                    "aligns with credential theft playbooks."
                ),
                evidence=summarize_list(credential_hits),
                affected_input="email_subject,email_body",
                remediation="Do not submit credentials or MFA codes from email links. Use a known-good portal instead.",
                confidence=0.96,
            )
        )

    if financial_hits:
        findings.append(
            build_finding(
                rule_id="MSG-FIN-003",
                title="Financial or payroll bait detected",
                category="credential_harvesting_risk",
                severity="high",
                score_contribution=14 + min(6, len(financial_hits) * 2),
                explanation=(
                    "Requests involving payroll, refunds, invoices, direct deposit changes, or payment issues "
                    "are common social-engineering themes used to extract sensitive information."
                ),
                evidence=summarize_list(financial_hits),
                affected_input="email_subject,email_body",
                remediation="Validate any payroll or payment-related request through internal finance or HR workflows.",
                confidence=0.88,
            )
        )

    if authority_hits:
        findings.append(
            build_finding(
                rule_id="MSG-AUTH-004",
                title="Authority impersonation language present",
                category="brand_impersonation_risk",
                severity="medium",
                score_contribution=10 + min(4, len(authority_hits) * 2),
                explanation=(
                    "The content claims to represent a security, IT, finance, or payroll authority to increase "
                    "compliance and trust."
                ),
                evidence=summarize_list(authority_hits),
                affected_input="email_body",
                remediation="Confirm the request with the real department using an internal contact directory.",
                confidence=0.83,
            )
        )

    if greeting_hits:
        findings.append(
            build_finding(
                rule_id="MSG-GREET-005",
                title="Generic or impersonal greeting detected",
                category="message_manipulation_risk",
                severity="medium",
                score_contribution=7,
                explanation=(
                    "Generic greetings are frequently used in bulk phishing because the sender does not know the "
                    "recipient's actual name or role."
                ),
                evidence=summarize_list(greeting_hits),
                affected_input="email_body",
                remediation="Treat generic account alerts with caution unless they can be verified independently.",
                confidence=0.77,
            )
        )

    punctuation_sequences = re.findall(r"[!?]{3,}", combined_text)
    uppercase_ratio = count_uppercase_ratio(subject + " " + body[:400])
    if punctuation_sequences or has_weird_capitalization(subject + " " + body[:600]) or uppercase_ratio >= 0.38:
        evidence = []
        if punctuation_sequences:
            evidence.append(f"Repeated punctuation observed: {punctuation_sequences[0]}")
        if uppercase_ratio >= 0.38:
            evidence.append(f"Uppercase ratio is elevated at {uppercase_ratio:.0%}.")
        if has_weird_capitalization(subject + " " + body[:600]):
            evidence.append("Mixed-case emphasis patterns resemble scam formatting.")
        findings.append(
            build_finding(
                rule_id="MSG-FORMAT-006",
                title="Suspicious formatting and emphasis patterns",
                category="message_manipulation_risk",
                severity="medium",
                score_contribution=8,
                explanation=(
                    "The message contains exaggerated punctuation or abnormal capitalization intended to amplify "
                    "urgency and social pressure."
                ),
                evidence=evidence,
                affected_input="email_subject,email_body",
                remediation="Cross-check the message against normal corporate communication style before acting.",
                confidence=0.72,
            )
        )

    if scam_hits:
        findings.append(
            build_finding(
                rule_id="MSG-SCAM-007",
                title="Scam-associated phrasing detected",
                category="message_manipulation_risk",
                severity="medium",
                score_contribution=9,
                explanation=(
                    "The language includes phrasing frequently seen in social-engineering and business email scam campaigns."
                ),
                evidence=summarize_list(scam_hits),
                affected_input="email_body",
                remediation="Review the sender identity and requested action carefully before engaging.",
                confidence=0.78,
            )
        )

    if attachment_hits:
        findings.append(
            build_finding(
                rule_id="MSG-ATTACH-008",
                title="Attachment lure wording observed",
                category="message_manipulation_risk",
                severity="medium",
                score_contribution=8,
                explanation=(
                    "The email references attached files or documents in a way commonly used to entice malware delivery or credential theft."
                ),
                evidence=summarize_list(attachment_hits),
                affected_input="email_body",
                remediation="Open attachments only after validating the sender and business context through trusted channels.",
                confidence=0.75,
            )
        )

    manipulation_indicators = urgency_hits + fear_hits + scam_hits + greeting_hits
    assessment = {
        "suspicious_phrases": suspicious_phrases,
        "manipulation_indicators": manipulation_indicators,
        "credential_indicators": credential_hits + financial_hits,
        "style_signals": {
            "uppercase_ratio": round(uppercase_ratio * 100, 1),
            "repeated_punctuation_count": len(punctuation_sequences),
            "weird_capitalization": has_weird_capitalization(subject + " " + body),
        },
        "summary": (
            "The message contains multiple signs of social engineering."
            if findings
            else "The message body does not exhibit strong phishing-style wording."
        ),
    }
    return {"findings": findings, "suspicious_phrases": suspicious_phrases, "assessment": assessment}
