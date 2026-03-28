"""Enterprise-style domain intelligence heuristics for PhishGuard X."""

from __future__ import annotations

from constants import BRAND_DOMAINS, SUSPICIOUS_DOMAIN_KEYWORDS, TRUST_WORDING
from utils import (
    get_registered_domain,
    get_subdomain_depth,
    normalize_for_compare,
    shannon_entropy,
    similarity,
)


CHAR_SUBSTITUTIONS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "@": "a"})


def _domain_base_label(domain: str) -> str:
    registered = get_registered_domain(domain)
    if not registered:
        return ""
    return registered.split(".")[0]


def _brand_candidates(context_text: str) -> list[str]:
    normalized_context = normalize_for_compare(context_text)
    matches = [brand for brand in BRAND_DOMAINS if brand in normalized_context]
    return matches


def score_domain_intelligence(domain: str, context_text: str = "") -> dict[str, object]:
    hostname = (domain or "").lower().strip(".")
    registered_domain = get_registered_domain(hostname)
    base_label = _domain_base_label(hostname)
    entropy = round(shannon_entropy(base_label), 2)
    subdomain_depth = get_subdomain_depth(hostname)
    keyword_hits = [keyword for keyword in SUSPICIOUS_DOMAIN_KEYWORDS if keyword in hostname]
    trust_wording_hits = [keyword for keyword in TRUST_WORDING if keyword in hostname]
    digit_count = sum(character.isdigit() for character in base_label)
    hyphen_count = base_label.count("-")
    random_style_score = 0
    indicators: list[str] = []
    likely_brand_spoof: str | None = None

    if entropy >= 3.35:
        random_style_score += 18
        indicators.append(f"Domain entropy is elevated ({entropy}), consistent with algorithmic naming.")
    elif entropy >= 3.0:
        random_style_score += 10
        indicators.append(f"Domain entropy is moderately high ({entropy}).")

    if digit_count >= 3:
        random_style_score += 10
        indicators.append("Multiple digits appear in the domain label.")

    if hyphen_count >= 2:
        random_style_score += 10
        indicators.append("Multiple hyphen separators increase domain complexity.")

    if subdomain_depth >= 2:
        random_style_score += 12
        indicators.append(f"Subdomain depth is unusually high ({subdomain_depth}).")

    if len(keyword_hits) >= 2:
        random_style_score += 16
        indicators.append(
            "Suspicious trust-building keywords cluster in the domain: "
            + ", ".join(sorted(keyword_hits[:4]))
            + "."
        )
    elif keyword_hits:
        random_style_score += 8
        indicators.append(f"Suspicious keyword present in domain: {keyword_hits[0]}.")

    if len(trust_wording_hits) >= 2:
        random_style_score += 8
        indicators.append("False trust wording appears designed to reassure the recipient.")

    normalized_base = normalize_for_compare(base_label).translate(CHAR_SUBSTITUTIONS)
    brand_targets = set(_brand_candidates(context_text))
    brand_targets.update(brand for brand in BRAND_DOMAINS if brand in normalized_base)

    for brand in sorted(brand_targets):
        official_domains = BRAND_DOMAINS[brand]
        if registered_domain in official_domains:
            continue
        official_labels = [official.split(".")[0] for official in official_domains]
        if brand in normalized_base:
            likely_brand_spoof = brand
            random_style_score += 22
            indicators.append(
                f"Domain embeds the brand keyword '{brand}' but does not match the official brand domain set."
            )
            break
        for official_label in official_labels:
            score = similarity(normalized_base, normalize_for_compare(official_label))
            if score >= 0.78:
                likely_brand_spoof = brand
                random_style_score += 18
                indicators.append(
                    f"Domain closely resembles the brand label '{official_label}' (similarity {score:.2f})."
                )
                break
        if likely_brand_spoof:
            break

    newly_created_style = False
    if len(base_label) >= 16 and (digit_count >= 2 or hyphen_count >= 1) and entropy >= 3.0:
        newly_created_style = True
        random_style_score += 10
        indicators.append("Domain naming pattern resembles disposable or newly registered infrastructure.")

    total_score = min(100, random_style_score)
    if total_score >= 75:
        risk_level = "Critical"
    elif total_score >= 50:
        risk_level = "High"
    elif total_score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return {
        "domain": hostname,
        "registered_domain": registered_domain,
        "base_label": base_label,
        "entropy": entropy,
        "subdomain_depth": subdomain_depth,
        "keyword_hits": keyword_hits,
        "trust_wording_hits": trust_wording_hits,
        "random_style_score": random_style_score,
        "likely_brand_spoof": likely_brand_spoof,
        "newly_created_style": newly_created_style,
        "indicators": indicators,
        "total_score": total_score,
        "risk_level": risk_level,
    }
