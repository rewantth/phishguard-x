"""URL analysis logic for phishing detection."""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from constants import BRAND_DOMAINS, REDIRECT_PARAMETERS, SUSPICIOUS_TLDS, SUSPICIOUS_URL_KEYWORDS, URL_SHORTENERS
from intelligence import score_domain_intelligence
from utils import (
    build_finding,
    dedupe_preserve_order,
    ensure_url_scheme,
    get_hostname,
    get_registered_domain,
    get_subdomain_depth,
    is_ip_hostname,
    normalize_for_compare,
    shannon_entropy,
    summarize_list,
)


def _display_text_domain(displayed_link_text: str) -> str:
    if "." not in (displayed_link_text or ""):
        return ""
    return get_registered_domain(get_hostname(displayed_link_text))


def _brand_match_in_domain(domain: str) -> str | None:
    normalized = normalize_for_compare(domain)
    for brand in BRAND_DOMAINS:
        if brand in normalized:
            return brand
    return None


def analyze_urls(
    urls: list[str],
    displayed_link_text: str = "",
    actual_destination_url: str = "",
    subject: str = "",
    body: str = "",
) -> dict[str, object]:
    candidate_urls = dedupe_preserve_order([*urls, actual_destination_url] if actual_destination_url else urls)
    context_text = " ".join(part for part in [subject, body, displayed_link_text] if part)
    findings = []
    url_assessments: list[dict[str, object]] = []

    shortener_evidence: list[str] = []
    ip_evidence: list[str] = []
    tld_evidence: list[str] = []
    insecure_evidence: list[str] = []
    obfuscation_evidence: list[str] = []
    mismatch_evidence: list[str] = []
    lookalike_evidence: list[str] = []

    displayed_domain = _display_text_domain(displayed_link_text)
    actual_registered_domain = get_registered_domain(get_hostname(actual_destination_url)) if actual_destination_url else ""

    for raw_url in candidate_urls:
        normalized_url = ensure_url_scheme(raw_url)
        parsed = urlparse(normalized_url)
        hostname = (parsed.hostname or "").lower()
        registered_domain = get_registered_domain(hostname)
        tld = registered_domain.split(".")[-1] if registered_domain else ""
        path = parsed.path or ""
        query_keys = list(parse_qs(parsed.query).keys())
        indicators: list[str] = []
        suspicious_keywords = [keyword for keyword in SUSPICIOUS_URL_KEYWORDS if keyword in normalized_url.lower()]
        risk_score = 0

        if registered_domain in URL_SHORTENERS:
            risk_score += 18
            indicators.append("URL uses a link-shortening service that hides the true destination.")
            shortener_evidence.append(raw_url)

        if is_ip_hostname(hostname):
            risk_score += 22
            indicators.append("URL points directly to an IP address instead of a recognizable domain.")
            ip_evidence.append(raw_url)

        if tld in SUSPICIOUS_TLDS:
            risk_score += 14
            indicators.append(f"URL uses a risky or abuse-prone top-level domain: .{tld}.")
            tld_evidence.append(raw_url)

        if get_subdomain_depth(hostname) >= 2:
            risk_score += 12
            indicators.append("URL uses a deep subdomain structure often seen in deceptive landing pages.")

        if hostname.count(".") >= 4:
            risk_score += 8
            indicators.append("Hostname contains an unusually high number of dot separators.")

        if path.count("/") >= 4 or len(path) >= 50:
            risk_score += 10
            indicators.append("URL path is unusually long or nested, which can indicate obfuscation.")
            obfuscation_evidence.append(raw_url)

        nested_redirect_values = [
            item
            for values in parse_qs(parsed.query).values()
            for item in values
            if isinstance(item, str)
        ]
        if "%" in normalized_url or any(value.startswith("http") for value in nested_redirect_values):
            risk_score += 9
            indicators.append("Encoded or nested URLs appear in the destination, indicating possible redirection or hiding.")
            obfuscation_evidence.append(raw_url)

        redirect_keys = [key for key in query_keys if key.lower() in REDIRECT_PARAMETERS]
        if redirect_keys:
            risk_score += 10
            indicators.append(
                "Query parameters suggest redirect behavior: " + ", ".join(sorted(redirect_keys[:3])) + "."
            )
            obfuscation_evidence.append(raw_url)

        if suspicious_keywords:
            risk_score += min(16, 6 + len(suspicious_keywords) * 3)
            indicators.append(
                "Suspicious login, verification, or account-security wording appears in the URL path or hostname."
            )

        if parsed.scheme != "https" and (suspicious_keywords or tld in SUSPICIOUS_TLDS or is_ip_hostname(hostname)):
            risk_score += 8
            indicators.append("Destination is not using HTTPS despite requesting security-sensitive actions.")
            insecure_evidence.append(raw_url)

        if hostname.count("-") >= 2:
            risk_score += 6
            indicators.append("Hostname contains multiple hyphen-separated bait terms.")

        entropy = shannon_entropy(registered_domain.split(".")[0] if registered_domain else hostname)
        if entropy >= 3.3:
            risk_score += 9
            indicators.append(f"Domain label entropy is elevated ({entropy:.2f}).")

        intelligence = score_domain_intelligence(hostname, context_text)
        if intelligence["likely_brand_spoof"]:
            risk_score += 16
            indicators.append(
                f"Domain appears to imitate the brand '{intelligence['likely_brand_spoof']}' without using an official domain."
            )
            lookalike_evidence.append(raw_url)

        embedded_brand = _brand_match_in_domain(hostname)
        if embedded_brand and registered_domain not in BRAND_DOMAINS.get(embedded_brand, set()):
            risk_score += 8
            indicators.append(f"Hostname embeds the brand keyword '{embedded_brand}' in a non-official domain.")
            lookalike_evidence.append(raw_url)

        if displayed_domain and actual_destination_url and raw_url == actual_destination_url and displayed_domain != actual_registered_domain:
            risk_score += 18
            indicators.append(
                f"Displayed link text suggests '{displayed_domain}' but the destination resolves to '{actual_registered_domain}'."
            )
            mismatch_evidence.append(f"{displayed_domain} -> {actual_registered_domain}")

        severity = "Critical" if risk_score >= 45 else "High" if risk_score >= 28 else "Medium" if risk_score >= 14 else "Low"
        url_assessments.append(
            {
                "url": raw_url,
                "normalized_url": normalized_url,
                "scheme": parsed.scheme,
                "hostname": hostname,
                "registered_domain": registered_domain,
                "tld": tld,
                "path": path,
                "query_keys": query_keys,
                "suspicious_keywords": suspicious_keywords,
                "risk_score": min(100, risk_score),
                "severity": severity,
                "indicators": indicators,
                "domain_intelligence": intelligence,
            }
        )

    suspicious_urls = [assessment for assessment in url_assessments if assessment["risk_score"] >= 14 or assessment["indicators"]]

    if shortener_evidence:
        findings.append(
            build_finding(
                rule_id="URL-SHORT-001",
                title="Shortened URL detected",
                category="url_risk",
                severity="medium",
                score_contribution=14,
                explanation="Link shorteners conceal the true destination and are routinely abused in phishing campaigns.",
                evidence=summarize_list(shortener_evidence),
                affected_input="urls",
                remediation="Expand and inspect shortened links before visiting them.",
                confidence=0.85,
            )
        )

    if ip_evidence:
        findings.append(
            build_finding(
                rule_id="URL-IP-002",
                title="IP-based destination identified",
                category="url_risk",
                severity="high",
                score_contribution=20,
                explanation="Credential pages and lures hosted directly on IP addresses are highly suspicious in business email contexts.",
                evidence=summarize_list(ip_evidence),
                affected_input="urls",
                remediation="Do not trust authentication prompts hosted on raw IP addresses.",
                confidence=0.95,
            )
        )

    if tld_evidence:
        findings.append(
            build_finding(
                rule_id="URL-TLD-003",
                title="Abuse-prone TLD present in linked destination",
                category="url_risk",
                severity="high",
                score_contribution=16,
                explanation="The linked destination uses a top-level domain with elevated abuse rates in phishing and disposable infrastructure.",
                evidence=summarize_list(tld_evidence),
                affected_input="urls",
                remediation="Prefer only official corporate or brand domains when performing sensitive actions.",
                confidence=0.86,
            )
        )

    if obfuscation_evidence:
        findings.append(
            build_finding(
                rule_id="URL-OBF-004",
                title="Obfuscated or redirect-oriented URL structure observed",
                category="url_risk",
                severity="high",
                score_contribution=17,
                explanation="Encoded values, nested redirects, and excessively long paths can hide the true destination from the recipient.",
                evidence=summarize_list(obfuscation_evidence),
                affected_input="urls",
                remediation="Inspect the full link path and redirect chain before trusting the destination.",
                confidence=0.9,
            )
        )

    if mismatch_evidence:
        findings.append(
            build_finding(
                rule_id="URL-MISMATCH-005",
                title="Displayed link text does not match the actual destination",
                category="brand_impersonation_risk",
                severity="critical",
                score_contribution=22,
                explanation="The visible link appears trustworthy, but the destination resolves to a different domain.",
                evidence=summarize_list(mismatch_evidence),
                affected_input="displayed_link_text,actual_destination_url",
                remediation="Hover and validate link destinations before clicking, especially on login or verification prompts.",
                confidence=0.97,
            )
        )

    if lookalike_evidence:
        findings.append(
            build_finding(
                rule_id="URL-LOOKALIKE-006",
                title="Lookalike or impersonating domain detected in URLs",
                category="domain_deception_risk",
                severity="high",
                score_contribution=18,
                explanation="One or more linked domains appear to imitate a trusted brand or security portal without using official infrastructure.",
                evidence=summarize_list(lookalike_evidence),
                affected_input="urls",
                remediation="Manually navigate to the official site instead of following embedded email links.",
                confidence=0.92,
            )
        )

    if insecure_evidence:
        findings.append(
            build_finding(
                rule_id="URL-HTTP-007",
                title="Risky non-HTTPS link detected",
                category="url_risk",
                severity="medium",
                score_contribution=9,
                explanation="The link requests sensitive actions over a non-HTTPS destination, which is uncommon for legitimate account workflows.",
                evidence=summarize_list(insecure_evidence),
                affected_input="urls",
                remediation="Avoid entering credentials on pages that do not use HTTPS.",
                confidence=0.8,
            )
        )

    assessment = {
        "url_count": len(url_assessments),
        "suspicious_url_count": len(suspicious_urls),
        "suspicious_urls": suspicious_urls,
        "summary": (
            "Linked destinations contain multiple phishing-style URL indicators."
            if suspicious_urls
            else "No major URL deception signals were detected."
        ),
    }
    return {"findings": findings, "url_assessments": url_assessments, "suspicious_urls": suspicious_urls, "assessment": assessment}
