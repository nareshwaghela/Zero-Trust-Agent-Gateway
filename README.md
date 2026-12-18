# Zero-Trust Security Gateway for AI Agents

[![Python tests](https://github.com/nareshwaghela/Zero-Trust-Agent-Gateway/actions/workflows/python-tests.yml/badge.svg)](https://github.com/nareshwaghela/Zero-Trust-Agent-Gateway/actions/workflows/python-tests.yml)

A small educational Python project demonstrating a policy-enforcing gateway between an AI agent and sensitive tools.

## Implemented controls

- Bearer-token authentication with constant-time token comparison and fail-closed behavior when the secret is missing.
- Exact tool allowlist authorization; a valid token does not grant access to every registered tool.
- Pydantic request validation and a hard request-body limit (default: 16 KiB), including streamed/chunked request bodies.
- Per-agent sliding-window rate limiting (default: 60 requests per 60 seconds) with HTTP 429 and a Retry-After header.
- Audit events for allowed, denied, rejected, failed, and rate-limited tool requests.
- Persistent local SQLite audit storage by default, using WAL mode and synchronous FULL commits.
- An outbound URL validation helper requiring HTTPS, port 443, an exact hostname allowlist, and globally routable DNS results.
- Automated unit, API, security-regression, and edge-case tests.
- GitHub Actions test matrix for Python 3.10, 3.11, and 3.12.

> **Scope warning:** This repository is an educational security gateway scaffold. Implemented controls improve the demo, but do not make it production-certified, independently audited, or safe to expose directly to the public internet without the deployment controls below.


> **Illustration note:** Any companion infographic is a conceptual architecture illustration. Its sample endpoint names, request payloads, and response bodies are illustrative and are not executable examples from this repository. Use the verified `/execute` and `/health` examples in this README as the source of truth. These examples demonstrate documented gateway behavior; they are educational demonstrations, not production integrations, independent penetration-test results, or security certification.

## Requirements

- Python 3.10+
- pip

## Setup on Windows (PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

If activation is blocked, use Command Prompt:

```cmd
.venv\Scripts\activate.bat
```

## Setup on macOS / Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

## Configure secrets and controls

Edit `.env` and replace the example token with a unique random secret. The sample values are:

```env
AGENT_API_TOKEN=replace-this-with-a-long-random-secret
AUDIT_DB_PATH=./audit.sqlite3
MAX_REQUEST_BYTES=16384
RATE_LIMIT_REQUESTS=60
RATE_LIMIT_WINDOW_SECONDS=60
OUTBOUND_ALLOWED_HOSTS=api.example.com
```

- Never commit `.env` or share the real token. It is excluded by `.gitignore`.
- Keep the SQLite database on a persistent volume and restrict filesystem permissions.
- The rate limiter is in-memory and per process. Multiple workers/replicas need a shared limiter such as Redis, plus a correctly configured trusted proxy if client IPs are used.
- `OUTBOUND_ALLOWED_HOSTS` is a comma-separated exact-host allowlist. The current demo has no outbound-fetch tool; the helper is provided for future integrations and must be called before any outbound request.

## Run the API

```bash
uvicorn app:app --reload
```

Open:
- API docs: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/health

## Send a test request

PowerShell:

```powershell
$headers = @{ Authorization = "Bearer replace-this-with-a-long-random-secret" }
$body = @{ tool = "read_status"; arguments = @{} } | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8000/execute -Method Post -Headers $headers -ContentType "application/json" -Body $body
```

macOS / Linux:

```bash
curl -X POST http://127.0.0.1:8000/execute \
  -H "Authorization: Bearer replace-this-with-a-long-random-secret" \
  -H "Content-Type: application/json" \
  -d '{"tool":"read_status","arguments":{}}'
```

The `read_status` and `summarize_text` tools are allowed for the demo agent. The `delete_data` tool is deliberately registered but not allowed.

## Try realistic agent scenarios

The examples below use the demo token from your local `.env`. Replace the placeholder with your own value. Never paste a real production token into screenshots, issues, or public documentation.

### Example 1: A permitted tool call

An operations assistant asks the gateway to check a service status:

```bash
curl -X POST http://127.0.0.1:8000/execute \\
  -H "Authorization: Bearer replace-this-with-a-long-random-secret" \\
  -H "Content-Type: application/json" \\
  -d '{"tool":"read_status","arguments":{}}'
```

Example response:

```json
{
  "agent_id": "demo-agent",
  "tool": "read_status",
  "result": {
    "status": "ok",
    "message": "Demo status tool ran successfully."
  }
}
```

### Example 2: A permitted text summarization call

A research assistant sends text to the explicitly allowed `summarize_text` tool:

```bash
curl -X POST http://127.0.0.1:8000/execute \\
  -H "Authorization: Bearer replace-this-with-a-long-random-secret" \\
  -H "Content-Type: application/json" \\
  -d '{"tool":"summarize_text","arguments":{"text":"Zero-trust security checks every agent request before a tool is allowed to execute."}}'
```

Example response:

```json
{
  "agent_id": "demo-agent",
  "tool": "summarize_text",
  "result": {
    "summary": "Zero-trust security checks every agent request before a tool is allowed to execute."
  }
}
```

### Example 3: A valid agent tries an unauthorized tool

Even with a valid token, the demo agent cannot call `delete_data` because that tool is not in its allowlist:

```bash
curl -i -X POST http://127.0.0.1:8000/execute \\
  -H "Authorization: Bearer replace-this-with-a-long-random-secret" \\
  -H "Content-Type: application/json" \\
  -d '{"tool":"delete_data","arguments":{}}'
```

Expected response:

```http
HTTP/1.1 403 Forbidden
Content-Type: application/json

{"detail":"Agent is not authorized to use this tool"}
```

The denial is also written to the audit store with the reason `tool_not_allowed`.

### Example 4: Invalid credentials

A request with a missing or incorrect bearer token is rejected before tool execution:

```json
{
  "detail": "Invalid agent credentials"
}
```

Expected HTTP status: `401 Unauthorized`.

### Example 5: Invalid tool arguments

The `summarize_text` tool requires a non-empty string. An empty value is rejected:

```json
{
  "tool": "summarize_text",
  "arguments": {
    "text": "   "
  }
}
```

Expected HTTP status: `422 Unprocessable Entity`.

### Example 6: Request flooding and oversized bodies

- Exceeding the configured sliding-window allowance returns `429 Too Many Requests` and a `Retry-After` header.
- Sending a request body larger than `MAX_REQUEST_BYTES` returns `413 Request Entity Too Large` before the endpoint processes it.

For a quick local rate-limit demonstration, temporarily set `RATE_LIMIT_REQUESTS=1` and `RATE_LIMIT_WINDOW_SECONDS=60` in `.env`, restart the API, then send the same valid request twice. The first should succeed; the second should be throttled. Restore your preferred settings afterwards.

## Threat scenarios at a glance

![Five practical AI agent threat scenarios and gateway defenses](assets/agent-threat-scenarios.svg)

| Real-world situation | Gateway behavior |
|---|---|
| Unknown caller or invalid token | Reject with 401 |
| Authenticated agent requests an unapproved tool | Reject with 403 and audit the denial |
| Invalid tool arguments | Reject with 422 |
| Request body exceeds the configured limit | Reject with 413 |
| Agent exceeds its request allowance | Reject with 429 |
| Future outbound integration targets an unapproved/private destination | SSRF helper rejects the URL before the caller makes a request* |

*The SSRF helper is currently a standalone, tested utility; no outbound-fetch tool is connected to it in this demo.

## Where this pattern can be useful

- **Customer-support agents:** restrict an assistant to reading order or ticket status; do not grant refund, deletion, or account-change tools by default.
- **Internal operations copilots:** allow approved health/status checks while keeping restart, deployment, and destructive actions behind separate authorization.
- **Research assistants:** allow text-processing tools while rejecting arbitrary network destinations and unapproved data-access tools.
- **Business workflow agents:** define a narrow tool allowlist per agent and retain an audit trail of decisions.

These are example deployment patterns, not integrations included in this repository. Real tools must enforce permissions in their own services too.

## Run tests

Run from the project folder after activating the virtual environment:

```bash
python -m pytest -v
```

The test suite covers:
- Missing, empty, incorrect, and case-mismatched bearer tokens.
- Malformed authorization headers and unauthenticated requests.
- Exact tool allowlisting, wildcard attempts, unknown tools, and audit decisions.
- Invalid request shapes and malformed tool arguments.
- Empty, whitespace-only, wrong-type, and oversized text input.
- Generic error responses when a tool raises an unexpected exception.
- Request-body size enforcement and rate-limit responses.
- Rate-limit isolation between agent identities.
- SQLite audit persistence and append behavior.
- SSRF URL policy: HTTPS-only, exact allowlists, credentials/port rejection, private IP rejection, and mixed public/private DNS answers.
- Public health-check behavior.

These are automated regression tests. They are not a substitute for independent penetration testing, fuzzing, threat modelling, or a formal security review.

## Automatic tests on GitHub

GitHub Actions installs dependencies and runs the test suite on Python 3.10, 3.11, and 3.12 whenever code is pushed to `main`, a pull request targets `main`, or the workflow is manually started. Open the **Actions** tab and select **Python tests** to see pass/fail logs.

## Project structure

```text
zero-trust-agent-gateway/
├── app.py
├── security.py
├── security_controls.py
├── audit.py
├── requirements.txt
├── .env.example
├── .gitignore
├── LICENSE
├── .github/
│   └── workflows/
│       └── python-tests.yml
└── tests/
    ├── test_security.py
    ├── test_security_edge_cases.py
    └── test_production_controls.py
```

## Security flow

The diagram below shows the request path, enforcement points, and audit outcome. Requests that fail a check are rejected and the decision is recorded.

![Zero-Trust Agent Gateway architecture infographic](assets/zero-trust-agent-security-gateway.svg)

![Zero-Trust Agent Gateway security flow](assets/zero-trust-security-flow.svg)

1. Enforce the HTTP request-body size limit before FastAPI parses the request.
2. Authenticate the bearer token.
3. Apply the per-agent rate limit.
4. Check the requested tool against the exact allowlist.
5. Confirm the tool is registered and validate its arguments.
6. Execute the tool and record the outcome in the audit store.

## SSRF helper usage

Before adding any outbound HTTP tool, validate its destination first:

```python
from security_controls import validate_outbound_url

safe_url = validate_outbound_url(
    "https://api.example.com/v1/status",
    allowed_hosts={"api.example.com"},
)
# Pass safe_url to an HTTP client configured with redirects disabled.
# If redirects are needed, validate every redirect destination again.
```

The helper rejects non-HTTPS URLs, non-standard ports, URL credentials, hosts outside the exact allowlist, and DNS answers that are not globally routable. DNS validation alone cannot eliminate DNS-rebinding/time-of-check-time-of-use risks; enforce outbound network egress restrictions as well.

## Production deployment checklist — still required

The following items are **not claimed as completed by this repository** and must be addressed before production deployment:

1. **Identity and secrets:** replace the single static demo token with managed identities or OAuth/OIDC, short-lived scoped credentials, rotation, revocation, and a secrets manager.
2. **Distributed rate limiting:** use Redis or an equivalent shared atomic store across workers/replicas. Configure trusted proxy headers only for known proxies.
3. **Network/SSRF enforcement:** connect the validator to every outbound HTTP integration; pin/verify resolved destinations at connection time where possible; revalidate redirects; block private, loopback, link-local, metadata, and internal ranges at the firewall/egress proxy. Do not rely on application URL parsing alone.
4. **Audit integrity and retention:** SQLite is local persistence, not centralized or tamper-proof storage. Production should forward events to a managed append-only/WORM-capable log service, restrict read/write access, define retention, encrypt backups, and alert on logging failures.
5. **Tool isolation:** run tools with least privilege in isolated workers/containers; enforce authorization again in each downstream service; add execution timeouts, CPU/memory limits, and safe cancellation.
6. **Transport and perimeter:** terminate TLS at a hardened reverse proxy/API gateway; configure authentication-aware throttling, firewall rules, security headers, and DDoS protection.
7. **Operations:** add structured monitoring, alerting, health/readiness checks, dependency and container scanning, patch management, backup/restore drills, and incident-response procedures.
8. **Security validation:** perform threat modelling, code review, fuzzing, dependency scanning, penetration testing, and a review of every real tool's side effects and permissions.

## Known limitations

- The demo has one configured agent identity and a static bearer token; it is not a multi-tenant identity platform.
- The in-memory rate limiter resets on process restart and is not shared across processes.
- The SSRF helper is not wired to a live outbound tool because this repository currently has no outbound-fetch integration.
- SQLite is durable local storage but is not a centralized, tamper-resistant audit service.
- The request middleware buffers up to the configured body limit in memory and is intended for small JSON API requests, not large uploads or streaming APIs.
- No independent penetration test or production certification has been performed.

## License

MIT. See [LICENSE](LICENSE).
