# Zero-Trust Security Gateway for AI Agents

[![Python tests](https://github.com/nareshwaghela/Zero-Trust-Agent-Gateway/actions/workflows/python-tests.yml/badge.svg)](https://github.com/nareshwaghela/Zero-Trust-Agent-Gateway/actions/workflows/python-tests.yml)

A small educational Python project demonstrating a policy-enforcing gateway between an AI agent and sensitive tools.

## Features
- Bearer-token authentication using a secret stored in an environment variable.
- Explicit tool allowlist authorization.
- Argument validation.
- JSON Lines audit logging for allowed and denied requests.
- FastAPI endpoint with interactive API docs.
- Automated tests with pytest.

> **Important:** This is a learning scaffold, not a production security audit or a complete MCP server. For production, use short-lived scoped credentials, secret rotation, durable centralized audit storage, rate limiting, network isolation, strict outbound request controls, and independent authorization inside each downstream tool.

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

## Configure the token

Open `.env` and replace the example value with a long random secret:

```env
AGENT_API_TOKEN=replace-this-with-a-long-random-secret
AUDIT_LOG_PATH=./audit.log
```

Never commit `.env` or share the token. It is excluded by `.gitignore`.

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

The `read_status` tool is allowed. The `delete_data` tool is deliberately not allowed.

## Run tests (easy check)

Run these commands from the project folder after activating the virtual environment:

**Windows PowerShell / Command Prompt / macOS / Linux:**

```bash
python -m pytest -v
```

A successful run ends with a green pytest summary showing the number of passed tests. If a test fails, pytest prints the failing test name and error details. No live API server or real API token is required for the automated tests.

### Security regression coverage

The test suite includes dedicated edge-case checks for:
- Missing, empty, incorrect, and case-mismatched bearer tokens.
- Malformed authorization headers and unauthenticated requests.
- Exact tool allowlisting (including wildcard and case-sensitivity checks).
- Invalid request shapes, empty/oversized tool names, and malformed arguments.
- Unknown tools, denied execution, and audit decisions.
- Empty, whitespace-only, wrong-type, and oversized text input.
- Generic error responses when a tool raises an unexpected exception.
- Public health-check behavior.

These are automated regression tests, not a penetration test or proof of production security. They validate the current demo's defined behavior and help catch regressions as the code changes.

### Automatic tests on GitHub

GitHub Actions automatically installs the dependencies and runs the test suite on Python 3.10, 3.11, and 3.12 whenever code is pushed to `main`, a pull request targets `main`, or the workflow is manually started. Open the **Actions** tab in this repository and select **Python tests** to see the run and its pass/fail logs. The badge at the top of this README shows the latest workflow status.

## Project structure

```text
zero-trust-agent-gateway/
├── app.py
├── security.py
├── audit.py
├── requirements.txt
├── .env.example
├── .gitignore
├── LICENSE
└── tests/
    └── test_security.py
```

## Security flow
1. Authenticate the agent using a bearer token.
2. Check whether the requested tool is explicitly allowlisted.
3. Validate arguments before execution.
4. Execute only registered and authorized tools.
5. Record the decision in the audit log.

A valid token does not grant access to every tool.

## Production limitations
This demo does not implement OAuth/OIDC, signed short-lived identities, a complete MCP transport, multi-tenant policy storage, distributed rate limiting, replay protection, sandboxing, or tamper-resistant audit retention.

Before production use, add managed identity and scoped credentials, secret rotation, downstream authorization, outbound network restrictions and SSRF defenses, rate limits, request limits, timeouts, centralized audit storage, monitoring, and a security review.

## License
MIT. See [LICENSE](LICENSE).
