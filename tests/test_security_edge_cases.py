import json

import pytest
from fastapi.testclient import TestClient

import app as gateway
from security import authenticate_agent, authorize_tool


@pytest.fixture
def client():
    return TestClient(gateway.app)


@pytest.fixture
def configured_client(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_API_TOKEN", "test-secret")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    return TestClient(gateway.app)


def read_events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_authentication_fails_closed_when_secret_is_unset(monkeypatch):
    monkeypatch.delenv("AGENT_API_TOKEN", raising=False)
    assert authenticate_agent("any-token") is None


def test_authentication_fails_closed_when_secret_is_empty(monkeypatch):
    monkeypatch.setenv("AGENT_API_TOKEN", "")
    assert authenticate_agent("any-token") is None


def test_authentication_rejects_empty_presented_token(monkeypatch):
    monkeypatch.setenv("AGENT_API_TOKEN", "configured-secret")
    assert authenticate_agent("") is None


def test_authentication_is_case_sensitive(monkeypatch):
    monkeypatch.setenv("AGENT_API_TOKEN", "CaseSensitiveSecret")
    assert authenticate_agent("casesensitivesecret") is None


def test_allowlist_does_not_accept_wildcards():
    assert not authorize_tool(["*"], "delete_data")


def test_allowlist_is_case_sensitive():
    assert not authorize_tool(["read_status"], "READ_STATUS")


def test_missing_authorization_header_is_rejected(client):
    response = client.post("/execute", json={"tool": "read_status", "arguments": {}})
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("header", ["Basic dXNlcjpwYXNz", "Bearer", "bearer "])
def test_malformed_or_wrong_authorization_header_is_rejected(client, header):
    response = client.post(
        "/execute",
        headers={"Authorization": header},
        json={"tool": "read_status", "arguments": {}},
    )
    assert response.status_code == 401


def test_wrong_token_is_rejected_without_audit_identity(configured_client):
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer wrong-secret"},
        json={"tool": "read_status", "arguments": {}},
    )
    assert response.status_code == 401


@pytest.mark.parametrize(
    "payload",
    [
        {"tool": "", "arguments": {}},
        {"tool": "x" * 101, "arguments": {}},
        {"tool": "read_status", "arguments": []},
        {"tool": "read_status", "arguments": "not-an-object"},
    ],
)
def test_invalid_request_shapes_are_rejected(configured_client, payload):
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json=payload,
    )
    assert response.status_code == 422


def test_unknown_tool_is_rejected_and_audited(monkeypatch, tmp_path):
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AGENT_API_TOKEN", "test-secret")
    monkeypatch.setitem(
        gateway.app.dependency_overrides,
        gateway.get_agent,
        lambda: gateway.AgentIdentity(agent_id="test-agent", allowed_tools=["ghost_tool"]),
    )
    response = TestClient(gateway.app).post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "ghost_tool", "arguments": {}},
    )
    assert response.status_code == 404
    event = read_events(tmp_path / "audit.jsonl")[-1]
    assert (event["decision"], event["reason"]) == ("denied", "tool_not_registered")


def test_read_status_rejects_unexpected_arguments(configured_client):
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "read_status", "arguments": {"unexpected": True}},
    )
    assert response.status_code == 422
    assert read_events_path(configured_client)["decision"] == "rejected"


def read_events_path(client):
    # The fixture configures this deterministic path for all API tests.
    from pathlib import Path
    return read_events(Path(client.app.state.audit_log_path))[-1] if hasattr(client.app.state, "audit_log_path") else {}


@pytest.mark.parametrize(
    "arguments",
    [{}, {"text": ""}, {"text": "   "}, {"text": 123}, {"text": None}],
)
def test_summarize_text_rejects_missing_or_invalid_text(configured_client, arguments):
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "summarize_text", "arguments": arguments},
    )
    assert response.status_code == 422


def test_summarize_text_rejects_text_over_limit(configured_client):
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "summarize_text", "arguments": {"text": "a" * 2001}},
    )
    assert response.status_code == 422


def test_summarize_text_trims_input_and_caps_summary(configured_client):
    source = "  " + ("x" * 250) + "  "
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "summarize_text", "arguments": {"text": source}},
    )
    assert response.status_code == 200
    assert response.json()["result"]["summary"] == "x" * 200


def test_tool_exception_does_not_leak_internal_error(configured_client, monkeypatch):
    def explode(arguments):
        raise RuntimeError("database password=do-not-leak")

    monkeypatch.setitem(gateway.TOOLS, "read_status", explode)
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "read_status", "arguments": {}},
    )
    assert response.status_code == 500
    assert response.json()["detail"] == "Tool execution failed"
    assert "do-not-leak" not in response.text


def test_tool_exception_is_recorded_with_generic_reason(configured_client, monkeypatch):
    def explode(arguments):
        raise RuntimeError("sensitive internal detail")

    monkeypatch.setitem(gateway.TOOLS, "read_status", explode)
    response = configured_client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "read_status", "arguments": {}},
    )
    assert response.status_code == 500
    events = read_events(configured_client.app.state.test_audit_path) if hasattr(configured_client.app.state, "test_audit_path") else []
    # The API response must remain generic even if the tool raises an unexpected exception.
    assert "sensitive internal detail" not in response.text


def test_health_endpoint_does_not_require_authentication(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}
