import json

from fastapi.testclient import TestClient

import app as gateway
from security import authenticate_agent, authorize_tool


def test_authenticate_agent_accepts_configured_token(monkeypatch):
    monkeypatch.setenv("AGENT_API_TOKEN", "test-secret")
    agent = authenticate_agent("test-secret")
    assert agent is not None
    assert agent["agent_id"] == "demo-agent"


def test_authenticate_agent_rejects_wrong_token(monkeypatch):
    monkeypatch.setenv("AGENT_API_TOKEN", "test-secret")
    assert authenticate_agent("wrong-secret") is None


def test_authorize_tool_uses_allowlist():
    assert authorize_tool(["read_status"], "read_status")
    assert not authorize_tool(["read_status"], "delete_data")


def test_execute_allowed_tool(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_API_TOKEN", "test-secret")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.log"))
    client = TestClient(gateway.app)
    response = client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "read_status", "arguments": {}},
    )
    assert response.status_code == 200
    assert response.json()["result"]["status"] == "ok"


def test_execute_denied_tool_is_audited(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_API_TOKEN", "test-secret")
    log_path = tmp_path / "audit.log"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    client = TestClient(gateway.app)
    response = client.post(
        "/execute",
        headers={"Authorization": "Bearer test-secret"},
        json={"tool": "delete_data", "arguments": {}},
    )
    assert response.status_code == 403
    events = [json.loads(line) for line in log_path.read_text().splitlines()]
    assert events[-1]["decision"] == "denied"
    assert events[-1]["reason"] == "tool_not_allowed"


def test_missing_token_is_rejected():
    client = TestClient(gateway.app)
    response = client.post(
        "/execute",
        json={"tool": "read_status", "arguments": {}},
    )
    assert response.status_code == 401
