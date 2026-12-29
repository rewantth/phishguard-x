import json

from scanner import (
    read_urls_from_csv,
    read_urls_from_text,
    report_to_html,
    report_to_json,
    scan_urls,
)


def test_read_urls_from_text_skips_blanks_and_comments():
    text = "https://a.com\n\n# a comment\n  https://b.com  \nhttps://a.com\n"
    assert read_urls_from_text(text) == ["https://a.com", "https://b.com"]


def test_read_urls_from_csv_named_column():
    csv_text = "name,url\nfoo,https://a.com\nbar,https://b.com\n"
    assert read_urls_from_csv(csv_text) == ["https://a.com", "https://b.com"]


def test_read_urls_from_csv_custom_column():
    csv_text = "link,note\nhttps://a.com,hi\n"
    assert read_urls_from_csv(csv_text, column="link") == ["https://a.com"]


def test_read_urls_from_csv_no_header():
    csv_text = "https://a.com\nhttps://b.com\n"
    assert read_urls_from_csv(csv_text) == ["https://a.com", "https://b.com"]


def test_scan_urls_scores_and_sorts_by_severity():
    report = scan_urls(
        [
            "https://account.microsoft.com/security",
            "http://192.168.10.55/login",
            "https://bit.ly/x",
        ]
    )
    assert report["total_urls"] == 3
    # The IP-based login URL should outrank the benign one.
    assert report["results"][0]["url"] == "http://192.168.10.55/login"
    assert report["results"][0]["signals"]
    assert report["flagged_urls"] >= 2


def test_report_json_is_valid():
    report = scan_urls(["http://192.168.10.55/login"])
    parsed = json.loads(report_to_json(report))
    assert parsed["total_urls"] == 1


def test_report_html_contains_url_and_escapes():
    report = scan_urls(['http://192.168.10.55/login?x=<script>'])
    html = report_to_html(report)
    assert "<!DOCTYPE html>" in html
    assert "192.168.10.55" in html
    assert "<script>" not in html  # angle brackets must be escaped
