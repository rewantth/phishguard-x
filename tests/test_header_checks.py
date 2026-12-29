from header_checks import analyze_headers


SPOOFED = (
    "From: Microsoft Security <no-reply@microsoft.com>\n"
    "Reply-To: collect@evil-login.xyz\n"
    "Return-Path: <bounce@evil-login.xyz>\n"
    "Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\n"
    "Received: from unknown (203.0.113.9) by mx.example.com with ESMTP\n"
)


def test_empty_headers_report_not_provided():
    result = analyze_headers("")
    assert result["findings"] == []
    assert result["assessment"]["provided"] is False


def test_auth_failure_detected():
    result = analyze_headers(SPOOFED)
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "HDR-AUTH-001" in rule_ids
    assert result["assessment"]["auth_results"]["dmarc"] == "fail"


def test_reply_to_mismatch_detected():
    result = analyze_headers(SPOOFED)
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "HDR-REPLYTO-002" in rule_ids


def test_return_path_mismatch_detected():
    result = analyze_headers(SPOOFED)
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "HDR-RETURNPATH-003" in rule_ids


def test_originating_ip_detected():
    result = analyze_headers(SPOOFED)
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "HDR-ORIGIN-004" in rule_ids
    assert result["assessment"]["originating_ip"] == "203.0.113.9"


def test_clean_headers_have_no_findings():
    clean = (
        "From: Team <noreply@company.com>\n"
        "Reply-To: noreply@company.com\n"
        "Return-Path: <noreply@company.com>\n"
        "Authentication-Results: mx.company.com; spf=pass; dkim=pass; dmarc=pass\n"
        "Received: from mail.company.com (mail.company.com) by mx.company.com\n"
    )
    result = analyze_headers(clean)
    assert result["findings"] == []
    assert result["assessment"]["provided"] is True
