from email_checks import analyze_email_content


def test_urgent_language_detection():
    result = analyze_email_content(
        "URGENT: Action required",
        "Your account will be locked today unless you verify immediately and respond now.",
    )
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "MSG-URGENT-001" in rule_ids


def test_credential_request_detection():
    result = analyze_email_content(
        "Security Alert",
        "Confirm your identity by sending your password and MFA code to keep your account active.",
    )
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "MSG-CRED-002" in rule_ids
