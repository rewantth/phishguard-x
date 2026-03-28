"""Weighted scoring and verdict generation for PhishGuard X."""

from __future__ import annotations

from constants import CATEGORY_DEFINITIONS, SEVERITY_BANDS
from utils import Finding, clamp


def classify_severity(score: int) -> str:
    for minimum, maximum, label in SEVERITY_BANDS:
        if minimum <= score <= maximum:
            return label
    return "Critical"


def calculate_category_scores(findings: list[Finding]) -> dict[str, int]:
    totals = {category: 0 for category in CATEGORY_DEFINITIONS}
    for finding in findings:
        totals[finding.category] = totals.get(finding.category, 0) + finding.score_contribution
    return {category: clamp(value, 0, 100) for category, value in totals.items()}


def calculate_confidence(findings: list[Finding], category_scores: dict[str, int], total_score: int) -> tuple[int, str]:
    if not findings:
        return 26, "Confidence is limited because the analysis found only minimal corroborating indicators."

    weighted_confidence = sum(finding.score_contribution * finding.confidence for finding in findings) / max(
        1, sum(finding.score_contribution for finding in findings)
    )
    category_diversity = len([value for value in category_scores.values() if value > 0]) / max(1, len(category_scores))
    evidence_volume_bonus = min(18, len(findings) * 3)
    score_alignment_bonus = min(12, total_score // 8)
    confidence_score = clamp((weighted_confidence * 62) + (category_diversity * 20) + evidence_volume_bonus + score_alignment_bonus, 10, 99)

    if confidence_score >= 80:
        explanation = "Confidence is high because multiple independent signal layers agree on the risk assessment."
    elif confidence_score >= 60:
        explanation = "Confidence is moderate-to-high; several signal families support the verdict, though not all are conclusive."
    elif confidence_score >= 40:
        explanation = "Confidence is moderate; the message shows caution indicators, but evidence is not uniformly strong."
    else:
        explanation = "Confidence is lower because the score relies on a limited set of weak or ambiguous indicators."
    return confidence_score, explanation


def build_executive_summary(
    *,
    total_score: int,
    severity: str,
    category_scores: dict[str, int],
    suspicious_url_count: int,
    sender_risk_score: int,
    total_findings: int,
) -> str:
    dominant_categories = [
        CATEGORY_DEFINITIONS[category]
        for category, score in sorted(category_scores.items(), key=lambda item: item[1], reverse=True)
        if score > 0
    ][:3]

    if severity == "Critical":
        return (
            f"Critical phishing likelihood detected. {total_findings} analyst findings were triggered, with the "
            f"strongest risk concentration in {', '.join(dominant_categories[:2]) or 'multiple layers'}. "
            f"{suspicious_url_count} suspicious link destination(s) and a sender risk score of {sender_risk_score}/100 reinforce the verdict."
        )
    if severity == "High":
        return (
            f"High-risk message. Multiple deception signals were identified across "
            f"{', '.join(dominant_categories[:2]) or 'the analyzed layers'}, and {suspicious_url_count} linked destination(s) require investigation."
        )
    if severity == "Medium":
        return (
            f"Medium-risk message. Several caution indicators were observed across "
            f"{', '.join(dominant_categories[:2]) or 'the inspected areas'}, but evidence is not fully conclusive."
        )
    return "Low-risk message. Minimal phishing indicators were observed, though routine caution and standard verification practices remain advisable."


def build_verdict(total_score: int, severity: str, category_scores: dict[str, int]) -> str:
    top_categories = [
        CATEGORY_DEFINITIONS[category]
        for category, value in sorted(category_scores.items(), key=lambda item: item[1], reverse=True)
        if value > 0
    ][:3]
    category_text = ", ".join(top_categories[:3]) or "baseline signal checks"

    if severity == "Critical":
        return (
            "Critical phishing likelihood detected. Multiple impersonation, credential-harvesting, and URL deception "
            f"indicators were identified across {category_text}."
        )
    if severity == "High":
        return (
            "High-risk message. Strong urgency, sender-domain inconsistency, and suspicious links indicate likely phishing behavior "
            f"with primary exposure in {category_text}."
        )
    if severity == "Medium":
        return (
            "Medium-risk message. Several caution indicators were detected, though evidence is not fully conclusive. "
            f"Primary signals were observed in {category_text}."
        )
    return "Low-risk message. Minimal phishing indicators were observed, but routine caution is still advised."


def score_findings(
    findings: list[Finding],
    *,
    suspicious_url_count: int,
    sender_risk_score: int,
) -> dict[str, object]:
    total_score = clamp(sum(finding.score_contribution for finding in findings), 0, 100)
    category_scores = calculate_category_scores(findings)
    severity = classify_severity(total_score)
    confidence, confidence_explanation = calculate_confidence(findings, category_scores, total_score)
    executive_summary = build_executive_summary(
        total_score=total_score,
        severity=severity,
        category_scores=category_scores,
        suspicious_url_count=suspicious_url_count,
        sender_risk_score=sender_risk_score,
        total_findings=len(findings),
    )
    verdict = build_verdict(total_score, severity, category_scores)
    category_breakdown = [
        {"key": category, "label": CATEGORY_DEFINITIONS[category], "score": score}
        for category, score in category_scores.items()
    ]
    return {
        "total_score": total_score,
        "severity": severity,
        "confidence": confidence,
        "confidence_explanation": confidence_explanation,
        "category_scores": category_scores,
        "category_breakdown": category_breakdown,
        "executive_summary": executive_summary,
        "verdict": verdict,
    }
