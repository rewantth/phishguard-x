"""Sender identity and impersonation analysis."""

from __future__ import annotations

import re

from constants import (
    BRAND_DOMAINS,
    FREE_EMAIL_PROVIDERS,
    SUSPICIOUS_DOMAIN_KEYWORDS,
    SUSPICIOUS_SENDER_LOCALPART_KEYWORDS,
)
from utils import (
    build_finding,
    get_registered_domain,
    normalize_for_compare,
    parse_sender_email,
    summarize_list,
)


CORPORATE_ROLE_KEYWORDS = [
    "security",
    "support",
    "helpdesk",
    "admin",
    "payroll",
    "human resources",
    "finance",
    "accounts",
    "billing",
    "it",
]


def _brand_mentions(text: str) -> list[str]:
    normalized = normalize_for_compare(text)
    return [brand for brand in BRAND_DOMAINS if brand in normalized]


def _match_role_keywords(text: str) -> list[str]:
    matches: list[str] = []
    for keyword in CORPORATE_ROLE_KEYWORDS:
        pattern = r"(?<![a-z0-9])" + re.escape(keyword).replace(r"\ ", r"\s+") + r"(?![a-z0-9])"
        if re.search(pattern, text):
            matches.append(keyword)
    return matches


def analyze_sender_identity(
    display_name: str,
    sender_email: str,
    subject: str = "",
    body: str = "",
) -> dict[str, object]:
    local_part, domain = parse_sender_email(sender_email)
    registered_domain = get_registered_domain(domain)
    findings = []
    combined_context = " ".join(part for part in [display_name, subject, body] if part)
    display_name_lower = display_name.lower()
    local_part_hits = [keyword for keyword in SUSPICIOUS_SENDER_LOCALPART_KEYWORDS if keyword in local_part]
    domain_keyword_hits = [keyword for keyword in SUSPICIOUS_DOMAIN_KEYWORDS if keyword in domain]
    free_provider = registered_domain in FREE_EMAIL_PROVIDERS
    corporate_role_hits = _match_role_keywords(display_name_lower)
    brand_mentions = _brand_mentions(combined_context)
    brand_spoofed = None

    if local_part_hits:
        findings.append(
            build_finding(
                rule_id="SND-LOCAL-001",
                title="Sender address uses phishing-associated keywords",
                category="sender_identity_risk",
                severity="medium",
                score_contribution=10 + min(6, len(local_part_hits) * 2),
                explanation=(
                    "The sender local part contains words frequently used in phishing identities such as "
                    "security, billing, verify, or support."
                ),
                evidence=summarize_list(local_part_hits),
                affected_input="sender_email_address",
                remediation="Validate the sender against trusted directory records before trusting the message.",
                confidence=0.79,
            )
        )

    if free_provider and (corporate_role_hits or brand_mentions):
        findings.append(
            build_finding(
                rule_id="SND-FREE-002",
                title="Free email provider used for an enterprise-style identity",
                category="sender_identity_risk",
                severity="high",
                score_contribution=18,
                explanation=(
                    "The sender claims a business, security, payroll, or brand identity while using a free email "
                    "provider, which is unusual for legitimate enterprise notifications."
                ),
                evidence=[registered_domain, *summarize_list(corporate_role_hits or brand_mentions)],
                affected_input="sender_display_name,sender_email_address",
                remediation="Treat the message as untrusted until the sender can be verified through official channels.",
                confidence=0.92,
            )
        )

    if domain_keyword_hits and registered_domain not in FREE_EMAIL_PROVIDERS:
        findings.append(
            build_finding(
                rule_id="SND-DOMAIN-003",
                title="Sender domain uses trust-building or login-themed wording",
                category="domain_deception_risk",
                severity="medium",
                score_contribution=11 + min(6, len(domain_keyword_hits) * 2),
                explanation=(
                    "The sender domain contains security, account, or verification language often used to imitate "
                    "legitimacy and drive credential collection."
                ),
                evidence=[registered_domain, *summarize_list(domain_keyword_hits)],
                affected_input="sender_email_address",
                remediation="Inspect the sender domain carefully and compare it with the brand's official domain.",
                confidence=0.82,
            )
        )

    for brand in brand_mentions:
        official_domains = BRAND_DOMAINS[brand]
        if registered_domain and registered_domain not in official_domains:
            brand_spoofed = brand
            findings.append(
                build_finding(
                    rule_id="SND-BRAND-004",
                    title="Display name or message references a brand that does not match the sender domain",
                    category="brand_impersonation_risk",
                    severity="high",
                    score_contribution=20,
                    explanation=(
                        "The sender claims affiliation with a recognizable brand, but the email address does not "
                        "use an official brand domain."
                    ),
                    evidence=[f"Claimed brand: {brand}", f"Observed sender domain: {registered_domain or domain}"],
                    affected_input="sender_display_name,sender_email_address,email_subject",
                    remediation="Navigate to the organization's site manually instead of using the email path.",
                    confidence=0.94,
                )
            )
            break

    if corporate_role_hits and domain and not brand_mentions and free_provider:
        findings.append(
            build_finding(
                rule_id="SND-ROLE-005",
                title="Department-style sender identity without a corporate domain",
                category="sender_identity_risk",
                severity="high",
                score_contribution=14,
                explanation=(
                    "Security, IT, payroll, or admin teams normally send from managed company domains, not "
                    "public mailbox providers."
                ),
                evidence=summarize_list(corporate_role_hits) + [registered_domain],
                affected_input="sender_display_name,sender_email_address",
                remediation="Validate the request with your internal help desk or security team before taking action.",
                confidence=0.87,
            )
        )

    sender_risk_score = min(100, sum(finding.score_contribution for finding in findings))
    trust_assessment = (
        "High sender risk due to impersonation and domain credibility issues."
        if sender_risk_score >= 50
        else "Moderate sender risk; identity signals should be independently validated."
        if sender_risk_score >= 25
        else "Limited sender identity concerns were detected."
    )

    assessment = {
        "display_name": display_name,
        "email_address": sender_email,
        "local_part": local_part,
        "domain": domain,
        "registered_domain": registered_domain,
        "free_provider": free_provider,
        "local_part_hits": local_part_hits,
        "domain_keyword_hits": domain_keyword_hits,
        "corporate_role_hits": corporate_role_hits,
        "brand_claims": brand_mentions,
        "brand_spoofed": brand_spoofed,
        "risk_score": sender_risk_score,
        "trust_assessment": trust_assessment,
    }
    return {"findings": findings, "assessment": assessment}
