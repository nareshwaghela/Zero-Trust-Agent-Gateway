import hmac
import os


def authenticate_agent(provided_token: str) -> dict | None:
    # Authenticate the single demo agent using a configured bearer token.
    expected_token = os.getenv("AGENT_API_TOKEN", "")
    if not expected_token or not provided_token:
        return None

    if not hmac.compare_digest(provided_token, expected_token):
        return None

    return {
        "agent_id": "demo-agent",
        "allowed_tools": ["read_status", "summarize_text"],
    }


def authorize_tool(allowed_tools: list[str], requested_tool: str) -> bool:
    # Access is granted only when the tool is explicitly allowlisted.
    return requested_tool in allowed_tools
