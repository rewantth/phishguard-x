from analyzer import analyze_email_threat
from domain_checks import analyze_domain_deception


def test_suspicious_domain_entropy_detection():
    result = analyze_domain_deception(
        "secure-paypal-verification-7x3.top",
        ["secure-paypal-verification-7x3.top"],
        "Verify your PayPal account now",
        "PayPal Security",
    )
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "DOM-INTEL-001" in rule_ids or "DOM-SPOOF-002" in rule_ids


def test_result_object_structure():
    analysis = analyze_email_threat(
        {
            "sender_display_name": "Microsoft Security Team",
            "sender_email_address": "security-alert@secure-microsoft-login.xyz",
            "email_subject": "URGENT: Verify immediately",
            "email_body": "Dear User, action required. Confirm your password and MFA code today.",
            "urls_text": "http://secure-microsoft-login.xyz/account-security/verify",
            "displayed_link_text": "https://portal.office.com/secure-message",
            "actual_destination_url": "http://secure-microsoft-login.xyz/account-security/verify",
            "raw_headers": "",
        }
    )
    expected_keys = {
        "analysis_id",
        "analyzed_at",
        "input",
        "score",
        "severity",
        "confidence",
        "executive_summary",
        "verdict",
        "category_scores",
        "findings",
        "suspicious_urls",
        "sender_analysis",
        "domain_analysis",
        "recommendations",
    }
    assert expected_keys.issubset(analysis.keys())
    assert analysis["findings"]
    assert isinstance(analysis["suspicious_urls"], list)


def test_actual_destination_only_is_accepted():
    analysis = analyze_email_threat(
        {
            "sender_display_name": "",
            "sender_email_address": "",
            "email_subject": "",
            "email_body": "",
            "urls_text": "",
            "displayed_link_text": "Secure sign-in",
            "actual_destination_url": "http://192.168.10.55/login",
            "raw_headers": "",
        }
    )
    assert analysis["input"]["actual_destination_url"] == "http://192.168.10.55/login"
    assert analysis["suspicious_urls"]
