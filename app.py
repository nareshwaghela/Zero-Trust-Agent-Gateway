from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from dotenv import load_dotenv

from audit import write_audit_event
from security import authenticate_agent, authorize_tool

load_dotenv()

app = FastAPI(
    title="Zero-Trust AI Agent Gateway",
    description="Educational authentication, authorization, validation, and audit logging demo.",
    version="1.0.0",
)

bearer_scheme = HTTPBearer(auto_error=False)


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
