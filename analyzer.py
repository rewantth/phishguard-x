"""Primary orchestration layer for PhishGuard X analysis."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from constants import MAX_FIELD_LENGTHS
from domain_checks import analyze_domain_deception
from email_checks import analyze_email_content
from header_checks import analyze_headers
from scoring import score_findings
from sender_checks import analyze_sender_identity
from url_checks import analyze_urls
from utils import (
    AnalysisInput,
    dedupe_preserve_order,
    extract_urls_from_text,
    findings_to_dicts,
    parse_email_domain,
    parse_urls_input,
    safe_text,
)


def normalize_input(payload: dict[str, Any]) -> AnalysisInput:
    if not isinstance(payload, dict):
        raise ValueError("Analysis input must be a JSON object of email attributes.")
    sender_display_name = safe_text(payload.get("sender_display_name"), MAX_FIELD_LENGTHS["sender_display_name"])
    sender_email_address = safe_text(payload.get("sender_email_address"), MAX_FIELD_LENGTHS["sender_email_address"])
    email_subject = safe_text(payload.get("email_subject"), MAX_FIELD_LENGTHS["email_subject"])
    email_body = safe_text(payload.get("email_body"), MAX_FIELD_LENGTHS["email_body"])
    urls_text = safe_text(payload.get("urls_text"), MAX_FIELD_LENGTHS["urls_text"])
    displayed_link_text = safe_text(payload.get("displayed_link_text"), MAX_FIELD_LENGTHS["displayed_link_text"])
    actual_destination_url = safe_text(
        payload.get("actual_destination_url"), MAX_FIELD_LENGTHS["actual_destination_url"]
    )
    raw_headers = safe_text(payload.get("raw_headers"), MAX_FIELD_LENGTHS["raw_headers"])

    urls = dedupe_preserve_order([*parse_urls_input(urls_text), *extract_urls_from_text(email_body)])
    sender_domain = parse_email_domain(sender_email_address)

    if not any([sender_display_name, sender_email_address, email_subject, email_body, urls, actual_destination_url]):
        raise ValueError("Provide at least one email attribute or URL before running analysis.")

    return AnalysisInput(
        sender_display_name=sender_display_name,
        sender_email_address=sender_email_address,
        sender_domain=sender_domain,
        email_subject=email_subject,
        email_body=email_body,
        urls=urls,
        displayed_link_text=displayed_link_text,
        actual_destination_url=actual_destination_url,
        raw_headers=raw_headers,
    )


def build_recommendations(analysis: dict[str, Any]) -> list[str]:
    findings = analysis["findings"]
    recommendations = []
    recommendations.extend(finding["remediation"] for finding in findings[:4])

    if analysis["severity"] in {"High", "Critical"}:
        recommendations.append("Quarantine the message and preserve it for security-team review.")
        recommendations.append("Reset potentially exposed credentials and invalidate active sessions if the user interacted.")
    if analysis["url_analysis"]["suspicious_url_count"]:
        recommendations.append("Block the observed domains or URLs in mail, web, and DNS security controls.")
    if analysis["sender_analysis"]["brand_spoofed"] or analysis["domain_analysis"]["overall_score"] >= 50:
        recommendations.append("Add a detection or watchlist entry for the impersonated brand and observed infrastructure.")

    deduped = []
    for recommendation in recommendations:
        if recommendation and recommendation not in deduped:
            deduped.append(recommendation)
    return deduped[:6]


def analyze_email_threat(payload: dict[str, Any]) -> dict[str, Any]:
    normalized = normalize_input(payload)
    content_results = analyze_email_content(normalized.email_subject, normalized.email_body)
    sender_results = analyze_sender_identity(
        normalized.sender_display_name,
        normalized.sender_email_address,
        normalized.email_subject,
        normalized.email_body,
    )
    url_results = analyze_urls(
        normalized.urls,
        normalized.displayed_link_text,
        normalized.actual_destination_url,
        normalized.email_subject,
        normalized.email_body,
    )

    url_domains = [item["hostname"] for item in url_results["url_assessments"] if item.get("hostname")]
    domain_results = analyze_domain_deception(
        normalized.sender_domain,
        url_domains,
        f"{normalized.email_subject} {normalized.email_body}",
        normalized.sender_display_name,
    )
    header_results = analyze_headers(normalized.raw_headers, normalized.sender_email_address)

    findings = [
        *content_results["findings"],
        *sender_results["findings"],
        *url_results["findings"],
        *domain_results["findings"],
        *header_results["findings"],
    ]
    findings = sorted(findings, key=lambda item: item.score_contribution, reverse=True)

    scoring_summary = score_findings(
        findings,
        suspicious_url_count=url_results["assessment"]["suspicious_url_count"],
        sender_risk_score=sender_results["assessment"]["risk_score"],
    )

    result = {
        "analysis_id": uuid4().hex[:12],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "input": {
            "sender_display_name": normalized.sender_display_name,
            "sender_email_address": normalized.sender_email_address,
            "sender_domain": normalized.sender_domain,
            "email_subject": normalized.email_subject,
            "email_body": normalized.email_body,
            "urls": normalized.urls,
            "displayed_link_text": normalized.displayed_link_text,
            "actual_destination_url": normalized.actual_destination_url,
            "raw_headers": normalized.raw_headers,
        },
        "score": scoring_summary["total_score"],
        "severity": scoring_summary["severity"],
        "confidence": scoring_summary["confidence"],
        "confidence_explanation": scoring_summary["confidence_explanation"],
        "executive_summary": scoring_summary["executive_summary"],
        "verdict": scoring_summary["verdict"],
        "category_scores": scoring_summary["category_scores"],
        "category_breakdown": scoring_summary["category_breakdown"],
        "findings": findings_to_dicts(findings),
        "triggered_rules": [
            {
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity,
                "category": finding.category,
                "score_contribution": finding.score_contribution,
                "confidence": round(finding.confidence * 100),
            }
            for finding in findings
        ],
        "suspicious_phrases": content_results["suspicious_phrases"],
        "content_analysis": content_results["assessment"],
        "sender_analysis": sender_results["assessment"],
        "url_analysis": url_results["assessment"],
        "suspicious_urls": url_results["suspicious_urls"],
        "domain_analysis": domain_results["assessment"],
        "header_analysis": header_results["assessment"],
        "header_analysis_status": header_results["assessment"]["summary"],
    }
    result["recommendations"] = build_recommendations(result)
    result["statistics"] = {
        "total_findings": len(result["findings"]),
        "high_confidence_findings": len([finding for finding in result["findings"] if finding["confidence"] >= 0.85]),
        "suspicious_url_count": result["url_analysis"]["suspicious_url_count"],
        "category_count": len([score for score in result["category_scores"].values() if score > 0]),
    }
    return result
