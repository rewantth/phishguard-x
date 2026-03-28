from sender_checks import analyze_sender_identity


def test_suspicious_sender_patterns():
    result = analyze_sender_identity(
        "Payroll Department",
        "payroll-updates.hr@gmail.com",
        "Payroll update required",
        "Update your direct deposit today.",
    )
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "SND-FREE-002" in rule_ids or "SND-ROLE-005" in rule_ids


def test_display_name_domain_mismatch():
    result = analyze_sender_identity(
        "Microsoft Security Team",
        "alerts@secure-microsoft-login.xyz",
        "Verify your Microsoft account",
        "Action required.",
    )
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "SND-BRAND-004" in rule_ids
