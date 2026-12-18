"""Persistent audit event storage.

SQLite is the default local durable store. Set AUDIT_LOG_PATH explicitly only
for legacy JSONL compatibility; production deployments should ship events to
a managed centralized append-only store with access controls and retention.
"""
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def _event(agent_id: str, tool: str, decision: str, reason: str) -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": agent_id,
        "tool": tool,
        "decision": decision,
        "reason": reason,
    }


def write_audit_event(agent_id: str, tool: str, decision: str, reason: str) -> None:
    event = _event(agent_id, tool, decision, reason)

    # Explicit AUDIT_LOG_PATH preserves compatibility with the original demo/tests.
    legacy_jsonl = os.getenv("AUDIT_LOG_PATH")
    if legacy_jsonl:
        log_path = Path(legacy_jsonl)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(event, separators=(",", ":")) + "\\n")
            log_file.flush()
            os.fsync(log_file.fileno())
        return

    db_path = Path(os.getenv("AUDIT_DB_PATH", "./audit.sqlite3"))
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path, timeout=10) as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute(
            """CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL
            )"""
        )
        connection.execute(
            """INSERT INTO audit_events
               (timestamp, agent_id, tool, decision, reason)
               VALUES (?, ?, ?, ?, ?)""",
            (event["timestamp"], event["agent_id"], event["tool"],
             event["decision"], event["reason"]),
        )
        connection.commit()


def read_audit_events(db_path: str | Path | None = None) -> list[dict]:
    """Read events for tests and local inspection; not exposed as an API route."""
    path = Path(db_path or os.getenv("AUDIT_DB_PATH", "./audit.sqlite3"))
    if not path.exists():
        return []
    with sqlite3.connect(path) as connection:
        connection.row_factory = sqlite3.Row
        try:
            rows = connection.execute(
                "SELECT timestamp, agent_id, tool, decision, reason "
                "FROM audit_events ORDER BY id"
            ).fetchall()
        except sqlite3.OperationalError:
            return []
    return [dict(row) for row in rows]
