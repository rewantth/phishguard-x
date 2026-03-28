from scoring import classify_severity, score_findings
from utils import build_finding


def test_score_calculation_correctness():
    findings = [
        build_finding(
            rule_id="TST-001",
            title="High confidence finding",
            category="url_risk",
            severity="high",
            score_contribution=30,
            explanation="Test finding.",
            evidence=["evidence"],
            affected_input="urls",
            remediation="Test remediation.",
            confidence=0.9,
        ),
        build_finding(
            rule_id="TST-002",
            title="Second finding",
            category="sender_identity_risk",
            severity="medium",
            score_contribution=20,
            explanation="Test finding.",
            evidence=["evidence"],
            affected_input="sender_email_address",
            remediation="Test remediation.",
            confidence=0.75,
        ),
    ]
    result = score_findings(findings, suspicious_url_count=1, sender_risk_score=20)
    assert result["total_score"] == 50
    assert result["category_scores"]["url_risk"] == 30
    assert result["category_scores"]["sender_identity_risk"] == 20


def test_severity_classification():
    assert classify_severity(24) == "Low"
    assert classify_severity(49) == "Medium"
    assert classify_severity(74) == "High"
    assert classify_severity(95) == "Critical"
