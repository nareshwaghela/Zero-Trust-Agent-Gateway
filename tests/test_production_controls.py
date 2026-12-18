import json
import socket

import pytest
from fastapi.testclient import TestClient

import app as gateway
from audit import read_audit_events, write_audit_event
from security_controls import SlidingWindowRateLimiter, validate_outbound_url


def test_rate_limiter_allows_limit_then_blocks():
    limiter = SlidingWindowRateLimiter()
    assert limiter.allow("agent-a", limit=2, window=60)
    assert limiter.allow("agent-a", limit=2, window=60)
    assert not limiter.allow("agent-a", limit=2, window=60)


def test_rate_limit_isolated_per_agent():
    limiter = SlidingWindowRateLimiter()
    assert limiter.allow("agent-a", limit=1, window=60)
    assert limiter.allow("agent-b", limit=1, window=60)
    assert not limiter.allow("agent-a", limit=1, window=60)


def test_execute_endpoint_returns_429_and_audits_limit(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_API_TOKEN", "test-secret")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "rate.jsonl"))
    monkeypatch.setenv("RATE_LIMIT_REQUESTS", "1")
    monkeypatch.setenv("RATE_LIMIT_WINDOW_SECONDS", "60")
    gateway.rate_limiter.reset()
    client = TestClient(gateway.app)
    headers = {"Authorization": "Bearer test-secret"}
    payload = {"tool": "read_status", "arguments": {}}

    assert client.post("/execute", headers=headers, json=payload).status_code == 200
    blocked = client.post("/execute", headers=headers, json=payload)
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"] == "60"
    events = [json.loads(line) for line in (tmp_path / "rate.jsonl").read_text().splitlines()]
    assert events[-1]["decision"] == "throttled"


def test_request_body_over_limit_is_rejected():
    client = TestClient(gateway.app)
    response = client.post(
        "/execute",
        content=b"x" * (gateway.MAX_REQUEST_BYTES + 1),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["detail"] == "Request body too large"


def test_sqlite_audit_store_persists_events(monkeypatch, tmp_path):
    db_path = tmp_path / "audit.sqlite3"
    monkeypatch.delenv("AUDIT_LOG_PATH", raising=False)
    monkeypatch.setenv("AUDIT_DB_PATH", str(db_path))
    write_audit_event("agent-1", "read_status", "allowed", "test")
    events = read_audit_events(db_path)
    assert len(events) == 1
    assert events[0]["agent_id"] == "agent-1"
    assert events[0]["decision"] == "allowed"


def test_sqlite_audit_store_appends_without_overwriting(monkeypatch, tmp_path):
    db_path = tmp_path / "audit.sqlite3"
    monkeypatch.delenv("AUDIT_LOG_PATH", raising=False)
    monkeypatch.setenv("AUDIT_DB_PATH", str(db_path))
    write_audit_event("agent-1", "read_status", "allowed", "first")
    write_audit_event("agent-1", "delete_data", "denied", "second")
    events = read_audit_events(db_path)
    assert [event["reason"] for event in events] == ["first", "second"]


def test_outbound_url_requires_https_and_allowlisted_host():
    with pytest.raises(ValueError):
        validate_outbound_url("http://example.com", {"example.com"})
    with pytest.raises(ValueError):
        validate_outbound_url("https://not-allowed.example", {"example.com"})


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pass@example.com/",
        "https://example.com:8443/",
        "https://127.0.0.1/",
        "https://[::1]/",
    ],
)
def test_outbound_url_rejects_credentials_nonstandard_ports_and_private_ips(url):
    with pytest.raises(ValueError):
        validate_outbound_url(url, {"example.com", "127.0.0.1", "::1"})


def test_outbound_url_rejects_hostname_resolving_to_private_ip(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="non-public"):
        validate_outbound_url("https://internal.example/path", {"internal.example"})


def test_outbound_url_accepts_allowlisted_public_destination(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert validate_outbound_url(
        "https://docs.example/path?q=1", {"docs.example"}
    ) == "https://docs.example/path?q=1"


def test_outbound_url_rejects_dns_with_mixed_public_and_private_answers(monkeypatch):
    def fake_getaddrinfo(*args, **kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(ValueError, match="non-public"):
        validate_outbound_url("https://mixed.example", {"mixed.example"})
