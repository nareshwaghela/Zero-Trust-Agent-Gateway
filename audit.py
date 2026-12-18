import json
import os
from datetime import datetime, timezone
from pathlib import Path


def write_audit_event(agent_id: str, tool: str, decision: str, reason: str) -> None:
    # Append one structured security event to a JSON Lines audit file.
    log_path = Path(os.getenv("AUDIT_LOG_PATH", "./audit.log"))
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": agent_id,
        "tool": tool,
        "decision": decision,
        "reason": reason,
    }
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(event, separators=(",", ":")) + "\n")
