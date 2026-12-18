from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from dotenv import load_dotenv
import json
import os

from audit import write_audit_event
from security import authenticate_agent, authorize_tool
from security_controls import SlidingWindowRateLimiter

load_dotenv()

app = FastAPI(
    title="Zero-Trust AI Agent Gateway",
    description="Educational authentication, authorization, validation, rate limiting, and audit logging demo.",
    version="1.1.0",
)

bearer_scheme = HTTPBearer(auto_error=False)
rate_limiter = SlidingWindowRateLimiter()
MAX_REQUEST_BYTES = int(os.getenv("MAX_REQUEST_BYTES", "16384"))


class RequestSizeLimitMiddleware:
    """ASGI middleware enforcing actual request-body bytes, including chunked bodies."""
    def __init__(self, application, max_bytes: int):
        if max_bytes < 1:
            raise ValueError("MAX_REQUEST_BYTES must be positive")
        self.application = application
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.application(scope, receive, send)
            return

        raw_length = dict(scope.get("headers", [])).get(b"content-length")
        if raw_length:
            try:
                if int(raw_length) > self.max_bytes:
                    await self._respond(send, 413, "Request body too large")
                    return
            except ValueError:
                await self._respond(send, 400, "Invalid request body")
                return

        # Buffer before dispatch. This also enforces the limit when Content-Length
        # is absent and the client streams the body in multiple ASGI messages.
        body = bytearray()
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body.extend(message.get("body", b""))
            if len(body) > self.max_bytes:
                await self._respond(send, 413, "Request body too large")
                return
            more_body = message.get("more_body", False)

        sent = False
        async def replay_receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return {"type": "http.disconnect"}

        await self.application(scope, replay_receive, send)

    async def _respond(self, send, code: int, detail: str):
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})


app.add_middleware(RequestSizeLimitMiddleware, max_bytes=MAX_REQUEST_BYTES)


class ExecuteRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=100)
    arguments: dict = Field(default_factory=dict)


class AgentIdentity(BaseModel):
    agent_id: str
    allowed_tools: list[str]


def get_agent(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> AgentIdentity:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    agent = authenticate_agent(credentials.credentials)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return AgentIdentity(**agent)


def read_status_tool(arguments: dict) -> dict:
    if arguments:
        raise ValueError("read_status does not accept arguments")
    return {"status": "ok", "message": "Demo status tool ran successfully."}


def summarize_text_tool(arguments: dict) -> dict:
    text = arguments.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("'text' must be a non-empty string")
    if len(text) > 2000:
        raise ValueError("'text' must be 2000 characters or fewer")
    return {"summary": text.strip()[:200]}


TOOLS = {
    "read_status": read_status_tool,
    "summarize_text": summarize_text_tool,
    # Registered for demonstration, but not granted to the demo agent.
    "delete_data": lambda arguments: {"deleted": True},
}


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/execute")
def execute_tool(
    request: ExecuteRequest,
    agent: AgentIdentity = Depends(get_agent),
):
    if not rate_limiter.allow(agent.agent_id):
        write_audit_event(agent.agent_id, request.tool, "throttled", "rate_limit_exceeded")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60")},
        )

    if not authorize_tool(agent.allowed_tools, request.tool):
        write_audit_event(agent.agent_id, request.tool, "denied", "tool_not_allowed")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Agent is not authorized to use this tool",
        )

    tool = TOOLS.get(request.tool)
    if tool is None:
        write_audit_event(agent.agent_id, request.tool, "denied", "tool_not_registered")
        raise HTTPException(status_code=404, detail="Tool does not exist")

    try:
        result = tool(request.arguments)
    except ValueError as exc:
        write_audit_event(agent.agent_id, request.tool, "rejected", "invalid_arguments")
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        write_audit_event(agent.agent_id, request.tool, "error", "tool_execution_error")
        raise HTTPException(status_code=500, detail="Tool execution failed") from exc

    write_audit_event(agent.agent_id, request.tool, "allowed", "authorized_and_executed")
    return {"agent_id": agent.agent_id, "tool": request.tool, "result": result}
