"""Authenticated transport shared by AgentWall adapters. Fails closed: no answer means no tool call."""
import os

import httpx


def url(path: str) -> str:
    return os.getenv("AGENTWALL_URL", "http://localhost:8000").rstrip("/") + path


def post(url, **kwargs):
    headers = dict(kwargs.pop("headers", {}))
    key = os.getenv("AGENTWALL_API_KEY", "")
    if key:
        headers["X-AgentWall-Key"] = key
    try:
        response = httpx.post(url, headers=headers, **kwargs)
        response.raise_for_status()
        return response
    except httpx.HTTPError as exc:
        raise PermissionError("AgentWall could not authorize this request") from exc


def check(tool: str, arguments, session_id: str, agent_id: str, approval_token: str = "") -> dict:
    """Ask AgentWall about one tool call. Returns the verdict; raises PermissionError on BLOCK."""
    result = post(url("/intercept"), timeout=15.0,
                  headers={"X-AgentWall-Approval-Token": approval_token} if approval_token else {},
                  json={"tool_name": tool, "arguments": arguments if isinstance(arguments, dict) else {"input": arguments},
                        "session_id": session_id, "agent_id": agent_id}).json()
    if result.get("verdict") not in ("PERMIT", "AUDIT"):
        raise PermissionError(f"AgentWall blocked {tool}: {result.get('reason')} (event {result.get('event_id')})")
    return result


def clean(output: str, tool: str, session_id: str, agent_id: str) -> str:
    """The tool output with injection patterns removed."""
    return post(url("/intercept/output"), timeout=15.0,
                json={"tool_name": tool, "output": output, "session_id": session_id, "agent_id": agent_id}).json()["output"]
