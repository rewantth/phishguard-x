"""Domain deception and spoofing assessments."""

from __future__ import annotations

from constants import BRAND_DOMAINS
from intelligence import score_domain_intelligence
from utils import build_finding, dedupe_preserve_order, get_registered_domain, normalize_for_compare, summarize_list


def _brand_mentions(text: str) -> list[str]:
    normalized = normalize_for_compare(text)
    return [brand for brand in BRAND_DOMAINS if brand in normalized]


def analyze_domain_deception(
    sender_domain: str,
    url_domains: list[str],
    message_text: str = "",
    display_name: str = "",
) -> dict[str, object]:
    domains = dedupe_preserve_order([sender_domain, *url_domains])
    findings = []
    brand_mentions = _brand_mentions(f"{display_name} {message_text}")
    assessments = [score_domain_intelligence(domain, f"{message_text} {display_name}") for domain in domains if domain]
    high_risk_domains = [assessment for assessment in assessments if assessment["total_score"] >= 45]
    spoofed_domains = [assessment for assessment in assessments if assessment["likely_brand_spoof"]]
    deep_subdomains = [assessment for assessment in assessments if assessment["subdomain_depth"] >= 2]

    if high_risk_domains:
        findings.append(
            build_finding(
                rule_id="DOM-INTEL-001",
                title="Domain composition aligns with phishing infrastructure",
                category="domain_deception_risk",
                severity="high",
                score_contribution=17,
                explanation=(
                    "Domain entropy, bait keywords, and structural complexity indicate infrastructure designed to "
                    "mimic trusted services while avoiding normal brand naming conventions."
                ),
                evidence=summarize_list([item["domain"] for item in high_risk_domains]),
                affected_input="sender_email_address,urls",
                remediation="Compare the observed domains with the brand's official login and support domains.",
                confidence=0.9,
            )
        )

    if spoofed_domains:
        findings.append(
            build_finding(
                rule_id="DOM-SPOOF-002",
                title="Likely spoofed brand domain pattern detected",
                category="brand_impersonation_risk",
                severity="high",
                score_contribution=19,
                explanation=(
                    "One or more domains resemble a trusted brand while failing official-domain checks, indicating likely impersonation."
                ),
                evidence=summarize_list(
                    [
                        f"{item['domain']} -> {item['likely_brand_spoof']}"
                        for item in spoofed_domains
                        if item["likely_brand_spoof"]
                    ]
                ),
                affected_input="sender_email_address,urls",
                remediation="Access the service through a bookmarked or manually entered official URL only.",
                confidence=0.94,
            )
        )

    if deep_subdomains:
        findings.append(
            build_finding(
                rule_id="DOM-SUB-003",
                title="Deceptive subdomain depth observed",
                category="domain_deception_risk",
                severity="medium",
                score_contribution=10,
                explanation=(
                    "Multiple nested subdomains can be used to bury the real registered domain and visually imitate trusted portals."
                ),
                evidence=summarize_list(
                    [f"{item['domain']} (depth {item['subdomain_depth']})" for item in deep_subdomains]
                ),
                affected_input="sender_email_address,urls",
                remediation="Validate the registered domain rather than trusting only the leftmost hostname labels.",
                confidence=0.79,
            )
        )

    sender_domain_registered = get_registered_domain(sender_domain)
    sender_assessment = next((item for item in assessments if item["domain"] == sender_domain), None)
    overall_score = min(100, max((item["total_score"] for item in assessments), default=0))
    assessment = {
        "sender_domain": sender_domain,
        "sender_registered_domain": sender_domain_registered,
        "sender_assessment": sender_assessment,
        "domains_reviewed": assessments,
        "brand_mentions": brand_mentions,
        "high_risk_domains": high_risk_domains,
        "overall_score": overall_score,
        "summary": (
            "Domain heuristics indicate strong deception risk."
            if overall_score >= 50
            else "Domain heuristics show moderate caution signals."
            if overall_score >= 25
            else "Domain composition appears relatively routine."
        ),
    }
    return {"findings": findings, "assessment": assessment}
