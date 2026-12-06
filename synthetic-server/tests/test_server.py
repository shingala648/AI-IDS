from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app, logger
from app.state import BLOCKED_SESSIONS, SESSIONS


client = TestClient(app)


def setup_function() -> None:
    SESSIONS.clear()
    BLOCKED_SESSIONS.clear()
    logger.clear()


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_login_and_list_resources_creates_audit_events() -> None:
    login = client.post(
        "/login",
        json={"username": "analyst-user", "source_ip": "198.51.100.10"},
    )
    assert login.status_code == 200
    session_id = login.json()["session_id"]

    response = client.get(
        "/resources",
        params={
            "actor": "analyst-user",
            "source_ip": "198.51.100.10",
            "session_id": session_id,
        },
    )
    assert response.status_code == 200
    events = client.get("/events").json()["events"]
    assert [event["event_name"] for event in events] == ["ConsoleLogin", "ListBuckets"]


def test_role_abuse_demo_chain_reaches_sensitive_data() -> None:
    login = client.post(
        "/login",
        json={"username": "analyst-user", "source_ip": "203.0.113.20"},
    )
    session_id = login.json()["session_id"]
    common = {
        "actor": "analyst-user",
        "source_ip": "203.0.113.20",
        "session_id": session_id,
        "region": "us-east-1",
    }

    assert client.get("/resources", params=common).status_code == 200
    assert client.post(
        "/assume-role", json={**common, "role_name": "AdminRole"}
    ).status_code == 200
    data = client.get(
        "/sensitive-data",
        params={**common, "resource_name": "sensitive-data-bucket"},
    )
    assert data.status_code == 200

    events = client.get("/events").json()["events"]
    assert [event["event_name"] for event in events] == [
        "ConsoleLogin",
        "ListBuckets",
        "AssumeRole",
        "GetObject",
    ]


def test_unknown_role_assumption_is_denied_and_logged() -> None:
    login = client.post(
        "/login",
        json={"username": "analyst-user", "source_ip": "203.0.113.20"},
    )
    session_id = login.json()["session_id"]
    response = client.post(
        "/assume-role",
        json={
            "actor": "analyst-user",
            "role_name": "UnknownRole",
            "source_ip": "203.0.113.20",
            "session_id": session_id,
            "region": "us-east-1",
        },
    )
    assert response.status_code == 403
    events = client.get("/events").json()["events"]
    assert events[-1]["event_name"] == "AssumeRole"
    assert events[-1]["response_status"] == "AccessDenied"


def test_analysis_explains_role_abuse_and_can_block_session() -> None:
    login = client.post(
        "/login",
        json={"username": "analyst-user", "source_ip": "203.0.113.20"},
    )
    session_id = login.json()["session_id"]
    common = {
        "actor": "analyst-user",
        "source_ip": "203.0.113.20",
        "session_id": session_id,
        "region": "us-east-1",
    }
    client.get("/resources", params=common)
    client.post("/assume-role", json={**common, "role_name": "AdminRole"})
    client.get("/sensitive-data", params={**common, "resource_name": "sensitive-data-bucket"})

    analysis = client.get("/analysis")
    assert analysis.status_code == 200
    assert analysis.json()["attack_type"] == "IAM role abuse"
    assert analysis.json()["sequence_found"] is True
    assert analysis.json()["attack_path"] == [
        "analyst-user",
        "AdminRole",
        "sensitive-data-bucket",
    ]

    blocked = client.post(
        "/response/block",
        json={
            "session_id": session_id,
            "approved_by": "test-operator",
            "reason": "Test containment approval",
        },
    )
    assert blocked.status_code == 200
    assert blocked.json()["blocked"] is True

    denied = client.get("/resources", params=common)
    assert denied.status_code == 403
    after = client.get("/analysis").json()
    assert after["blocked"] is True
    assert after["alert_status"] == "BLOCKED"
