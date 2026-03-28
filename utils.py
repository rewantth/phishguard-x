"""Utility helpers and shared dataclasses for PhishGuard X."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from difflib import SequenceMatcher
from email.utils import parseaddr
import ipaddress
import re
from typing import Any, Iterable
from urllib.parse import urlparse


COMMON_MULTI_PART_SUFFIXES = {"co.uk", "com.au", "co.jp", "org.uk", "ac.uk"}
URL_PATTERN = re.compile(r"https?://[^\s<>'\"()]+|www\.[^\s<>'\"()]+", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str
    score_contribution: int
    explanation: str
    evidence: list[str]
    affected_input: str
    remediation: str
    confidence: float
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AnalysisInput:
    sender_display_name: str
    sender_email_address: str
    sender_domain: str
    email_subject: str
    email_body: str
    urls: list[str]
    displayed_link_text: str
    actual_destination_url: str
    raw_headers: str


def clamp(value: float | int, minimum: int, maximum: int) -> int:
    return int(max(minimum, min(maximum, value)))


def safe_text(value: Any, limit: int = 2000) -> str:
    if value is None:
        return ""
    clean = str(value).replace("\x00", "").replace("\r\n", "\n").strip()
    return clean[:limit]


def parse_sender_email(sender_email: str) -> tuple[str, str]:
    _, address = parseaddr(sender_email or "")
    normalized = address.strip().lower()
    if "@" not in normalized:
        return normalized, ""
    local_part, domain = normalized.rsplit("@", 1)
    return local_part, domain


def parse_email_domain(sender_email: str) -> str:
    _, domain = parse_sender_email(sender_email)
    return domain


def dedupe_preserve_order(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    results: list[str] = []
    for value in values:
        if not value:
            continue
        if value not in seen:
            seen.add(value)
            results.append(value)
    return results


def parse_urls_input(text: str) -> list[str]:
    if not text:
        return []
    candidates = [chunk.strip(" \t,;") for chunk in re.split(r"[\n,]+", text) if chunk.strip()]
    return dedupe_preserve_order(candidates)


def extract_urls_from_text(text: str) -> list[str]:
    if not text:
        return []
    return dedupe_preserve_order(URL_PATTERN.findall(text))


def ensure_url_scheme(url: str) -> str:
    if not url:
        return ""
    cleaned = url.strip()
    if cleaned.lower().startswith(("http://", "https://")):
        return cleaned
    return f"https://{cleaned}"


def get_hostname(url: str) -> str:
    normalized = ensure_url_scheme(url)
    parsed = urlparse(normalized)
    return (parsed.hostname or "").lower()


def get_registered_domain(domain: str) -> str:
    hostname = (domain or "").lower().strip(".")
    if not hostname:
        return ""
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass
    parts = hostname.split(".")
    if len(parts) <= 2:
        return hostname
    suffix = ".".join(parts[-2:])
    complex_suffix = ".".join(parts[-3:])
    if suffix in COMMON_MULTI_PART_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    if complex_suffix.endswith(tuple(COMMON_MULTI_PART_SUFFIXES)) and len(parts) >= 4:
        return ".".join(parts[-4:])
    return ".".join(parts[-2:])


def get_subdomain_depth(domain: str) -> int:
    hostname = (domain or "").lower().strip(".")
    registered = get_registered_domain(hostname)
    if not hostname or not registered:
        return 0
    if hostname == registered:
        return 0
    remaining = hostname[: -len(registered)].strip(".")
    return 0 if not remaining else len(remaining.split("."))


def tokenize_domain(domain: str) -> list[str]:
    registered = get_registered_domain(domain)
    return [token for token in re.split(r"[\W_]+", registered.replace(".", "-")) if token]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {char: value.count(char) / len(value) for char in set(value)}
    return -sum(probability * __import__("math").log2(probability) for probability in counts.values())


def count_uppercase_ratio(text: str) -> float:
    letters = [character for character in text if character.isalpha()]
    if not letters:
        return 0.0
    uppercase = [character for character in letters if character.isupper()]
    return len(uppercase) / len(letters)


def has_weird_capitalization(text: str) -> bool:
    mixed_case_words = re.findall(r"\b[a-z]+[A-Z]{2,}[a-zA-Z]*\b", text)
    all_caps_words = [word for word in re.findall(r"\b[A-Z]{4,}\b", text) if word not in {"MFA", "OTP"}]
    return len(mixed_case_words) >= 2 or len(all_caps_words) >= 3


def is_ip_hostname(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def similarity(left: str, right: str) -> float:
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left, right).ratio()


def normalize_for_compare(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (value or "").lower())


def match_phrases(text: str, phrases: Iterable[str]) -> list[str]:
    lowered = (text or "").lower()
    matches = [phrase for phrase in phrases if phrase.lower() in lowered]
    return dedupe_preserve_order(matches)


def summarize_list(items: Iterable[str], limit: int = 4) -> list[str]:
    values = [item for item in items if item]
    if len(values) <= limit:
        return values
    remainder = len(values) - limit
    return values[:limit] + [f"+{remainder} more"]


def build_finding(
    *,
    rule_id: str,
    title: str,
    category: str,
    severity: str,
    score_contribution: int,
    explanation: str,
    evidence: Iterable[str],
    affected_input: str,
    remediation: str,
    confidence: float,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=title,
        category=category,
        severity=severity,
        score_contribution=score_contribution,
        explanation=explanation,
        evidence=[item for item in evidence if item],
        affected_input=affected_input,
        remediation=remediation,
        confidence=max(0.05, min(0.99, confidence)),
        metadata=metadata or {},
    )


def findings_to_dicts(findings: Iterable[Finding]) -> list[dict[str, Any]]:
    return [finding.to_dict() for finding in findings]
