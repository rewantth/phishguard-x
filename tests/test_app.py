import pytest

from app import app as flask_app


@pytest.fixture
def client():
    flask_app.config.update(TESTING=True)
    return flask_app.test_client()


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_index_renders(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"PhishGuard X" in response.data


def test_analyze_form_renders_result(client):
    response = client.post(
        "/analyze",
        data={
            "sender_email_address": "security-alert@secure-microsoft-login.xyz",
            "sender_display_name": "Microsoft Security Team",
            "email_subject": "Verify immediately",
            "email_body": "Confirm your password and MFA code now.",
        },
    )
    assert response.status_code == 200


def test_analyze_empty_form_returns_400(client):
    response = client.post("/analyze", data={})
    assert response.status_code == 400


def test_api_analyze_rejects_empty(client):
    response = client.post("/api/analyze", json={})
    assert response.status_code == 400
    assert "error" in response.get_json()


def test_api_analyze_rejects_non_object(client):
    response = client.post("/api/analyze", json=[1, 2, 3])
    assert response.status_code == 400


def test_api_analyze_success(client):
    response = client.post(
        "/api/analyze",
        json={
            "sender_email_address": "security-alert@secure-microsoft-login.xyz",
            "sender_display_name": "Microsoft Security Team",
            "email_subject": "Verify",
            "email_body": "Confirm your password and MFA code now.",
        },
    )
    assert response.status_code == 200
    assert response.get_json()["findings"]


def test_scan_page_get(client):
    response = client.get("/scan")
    assert response.status_code == 200
    assert b"Bulk URL scan" in response.data


def test_scan_page_post_renders_table(client):
    response = client.post("/scan", data={"urls_text": "http://192.168.10.55/login"})
    assert response.status_code == 200
    assert b"192.168.10.55" in response.data


def test_api_scan_success(client):
    response = client.post("/api/scan", json={"urls": ["http://192.168.10.55/login"]})
    assert response.status_code == 200
    body = response.get_json()
    assert body["total_urls"] == 1
    assert body["results"][0]["signals"]


def test_api_scan_rejects_empty(client):
    response = client.post("/api/scan", json={"urls": []})
    assert response.status_code == 400
