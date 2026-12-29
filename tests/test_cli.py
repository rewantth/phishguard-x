import json

from cli import main


def test_analyze_json_output(capsys):
    code = main(
        [
            "analyze",
            "--sender-email",
            "security-alert@secure-microsoft-login.xyz",
            "--sender-name",
            "Microsoft Security Team",
            "--subject",
            "Verify immediately",
            "--body",
            "Confirm your password and MFA code now.",
        ]
    )
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["severity"] in {"Low", "Medium", "High", "Critical"}
    assert out["findings"]


def test_analyze_fail_on_risk_exit_code(capsys):
    code = main(
        [
            "analyze",
            "--sender-email",
            "security-alert@secure-microsoft-login.xyz",
            "--sender-name",
            "Microsoft Security Team",
            "--subject",
            "URGENT verify",
            "--body",
            "Confirm your password and MFA code now or your account is suspended.",
            "--fail-on-risk",
        ]
    )
    assert code == 2  # High/Critical verdict


def test_analyze_json_file_stdin(capsys, monkeypatch):
    import io

    payload = json.dumps({"email_body": "hello team, no action needed"})
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    code = main(["analyze", "--json-file", "-"])
    assert code == 0


def test_analyze_rejects_non_object_json(capsys, monkeypatch):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO("[1, 2, 3]"))
    code = main(["analyze", "--json-file", "-"])
    assert code == 1
    assert "error" in capsys.readouterr().err


def test_scan_writes_reports(tmp_path):
    json_out = tmp_path / "report.json"
    html_out = tmp_path / "report.html"
    code = main(
        [
            "scan",
            "--url",
            "http://192.168.10.55/login",
            "--url",
            "https://bit.ly/x",
            "--json-out",
            str(json_out),
            "--html-out",
            str(html_out),
        ]
    )
    assert code == 0
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["total_urls"] == 2
    assert "<!DOCTYPE html>" in html_out.read_text(encoding="utf-8")


def test_scan_from_input_file(tmp_path, capsys):
    url_file = tmp_path / "urls.txt"
    url_file.write_text("http://192.168.10.55/login\nhttps://bit.ly/x\n", encoding="utf-8")
    code = main(["scan", "--input", str(url_file), "--format", "text"])
    assert code == 0
    assert "bulk scan" in capsys.readouterr().out.lower()


def test_scan_requires_urls(capsys):
    code = main(["scan"])
    assert code == 1
    assert "No URLs" in capsys.readouterr().err
