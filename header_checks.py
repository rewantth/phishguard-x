"""Raw email header analysis for PhishGuard X.

Parses pasted message headers and looks for the signals that often give a
spoofed message away: authentication results that did not pass, a Reply-To or
Return-Path that points somewhere other than the visible sender, and a sending
chain that originates from a raw IP address.
"""

from __future__ import annotations

from email import message_from_string
from email.policy import default as default_policy
import re

from constants import AUTH_FAILURE_VALUES, AUTH_RESULT_METHODS
from utils import (
    build_finding,
    get_registered_domain,
    is_ip_hostname,
    parse_sender_email,
    summarize_list,
)


IP_IN_RECEIVED = re.compile(r"[\[(]?(\d{1,3}(?:\.\d{1,3}){3})[\])]?")


def _address_domain(header_value: str) -> str:
    _, domain = parse_sender_email(header_value or "")
    return get_registered_domain(domain)


def _parse_auth_results(message) -> dict[str, str]:
    """Return the most severe result seen per method (spf/dkim/dmarc)."""
    raw_values = []
    for header in ("Authentication-Results", "ARC-Authentication-Results"):
        raw_values.extend(message.get_all(header, []))
    spf_header = message.get_all("Received-SPF", [])

    results: dict[str, str] = {}
    blob = " ; ".join(str(value) for value in raw_values).lower()
    for method in AUTH_RESULT_METHODS:
        match = re.search(rf"\b{method}\s*=\s*([a-z]+)", blob)
        if match:
            results[method] = match.group(1)

    if "spf" not in results and spf_header:
        first_word = str(spf_header[0]).strip().split()[0:1]
        if first_word:
            results["spf"] = first_word[0].lower().strip(":")
    return results


def _originating_ip(message) -> str:
    received_headers = message.get_all("Received", [])
    if not received_headers:
        return ""
    # The last Received header is normally the earliest hop in the chain.
    earliest = str(received_headers[-1])
    matches = IP_IN_RECEIVED.findall(earliest)
    for candidate in matches:
        if is_ip_hostname(candidate):
            return candidate
    return ""


def analyze_headers(raw_headers: str, sender_email_address: str = "") -> dict[str, object]:
    findings: list = []
    raw = (raw_headers or "").strip()
    if not raw:
        return {
            "findings": [],
            "assessment": {
                "provided": False,
                "summary": "No raw headers were provided.",
                "auth_results": {},
                "from_domain": "",
                "reply_to_domain": "",
                "return_path_domain": "",
                "received_hops": 0,
                "originating_ip": "",
            },
        }

    message = message_from_string(raw, policy=default_policy)

    from_domain = _address_domain(message.get("From", "")) or get_registered_domain(
        parse_sender_email(sender_email_address)[1]
    )
    reply_to_domain = _address_domain(message.get("Reply-To", ""))
    return_path_domain = _address_domain(message.get("Return-Path", ""))
    auth_results = _parse_auth_results(message)
    received_hops = len(message.get_all("Received", []))
    originating_ip = _originating_ip(message)

    failed_methods = sorted(
        method for method, value in auth_results.items() if value in AUTH_FAILURE_VALUES
    )
    if failed_methods:
        dmarc_or_spf = any(method in {"spf", "dmarc"} for method in failed_methods)
        findings.append(
            build_finding(
                rule_id="HDR-AUTH-001",
                title="Email authentication did not pass",
                category="sender_identity_risk",
                severity="high" if dmarc_or_spf else "medium",
                score_contribution=18 if dmarc_or_spf else 11,
                explanation=(
                    "One or more sender-authentication checks (SPF, DKIM, or DMARC) reported a "
                    "failing or missing result, which is common when a message is spoofed or sent "
                    "through infrastructure the real domain did not authorize."
                ),
                evidence=summarize_list(
                    [f"{method.upper()}={auth_results[method]}" for method in failed_methods]
                ),
                affected_input="raw_headers",
                remediation="Treat the sender as unverified and confirm through a trusted channel before acting.",
                confidence=0.9 if dmarc_or_spf else 0.8,
            )
        )

    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        findings.append(
            build_finding(
                rule_id="HDR-REPLYTO-002",
                title="Reply-To domain differs from the sender domain",
                category="sender_identity_risk",
                severity="high",
                score_contribution=16,
                explanation=(
                    "Replies would be routed to a different domain than the one the message appears "
                    "to come from. Attackers use this to collect responses on infrastructure they control."
                ),
                evidence=[f"From: {from_domain}", f"Reply-To: {reply_to_domain}"],
                affected_input="raw_headers",
                remediation="Do not reply directly; reach the sender through a known, independently verified address.",
                confidence=0.88,
            )
        )

    if return_path_domain and from_domain and return_path_domain != from_domain:
        findings.append(
            build_finding(
                rule_id="HDR-RETURNPATH-003",
                title="Return-Path domain differs from the sender domain",
                category="domain_deception_risk",
                severity="medium",
                score_contribution=12,
                explanation=(
                    "The envelope Return-Path points to a different domain than the visible From "
                    "address, which can indicate relayed or spoofed delivery."
                ),
                evidence=[f"From: {from_domain}", f"Return-Path: {return_path_domain}"],
                affected_input="raw_headers",
                remediation="Compare the envelope sender against the expected domain before trusting the message.",
                confidence=0.76,
            )
        )

    if originating_ip:
        findings.append(
            build_finding(
                rule_id="HDR-ORIGIN-004",
                title="Message originates from a raw IP address",
                category="domain_deception_risk",
                severity="medium",
                score_contribution=9,
                explanation=(
                    "The earliest hop in the Received chain is a bare IP address rather than a named "
                    "mail host, which is more common for ad hoc or disposable sending infrastructure."
                ),
                evidence=[f"Originating host: {originating_ip}"],
                affected_input="raw_headers",
                remediation="Check the originating IP against the sender's expected mail infrastructure.",
                confidence=0.6,
            )
        )

    risk_score = min(100, sum(finding.score_contribution for finding in findings))
    assessment = {
        "provided": True,
        "from_domain": from_domain,
        "reply_to_domain": reply_to_domain,
        "return_path_domain": return_path_domain,
        "auth_results": auth_results,
        "failed_auth_methods": failed_methods,
        "received_hops": received_hops,
        "originating_ip": originating_ip,
        "risk_score": risk_score,
        "summary": (
            "Header analysis found sender-authentication or routing inconsistencies."
            if findings
            else "Headers were parsed and no major authentication or routing issues were found."
        ),
    }
    return {"findings": findings, "assessment": assessment}
