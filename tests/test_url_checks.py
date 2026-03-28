from url_checks import analyze_urls


def test_url_shortener_detection():
    result = analyze_urls(["https://bit.ly/security-update"])
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "URL-SHORT-001" in rule_ids


def test_ip_url_detection():
    result = analyze_urls(["http://192.168.10.55/login"])
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "URL-IP-002" in rule_ids
    assert result["suspicious_urls"][0]["registered_domain"] == "192.168.10.55"


def test_suspicious_tld_detection():
    result = analyze_urls(["https://secure-login-update.top/verify"])
    rule_ids = {finding.rule_id for finding in result["findings"]}
    assert "URL-TLD-003" in rule_ids
