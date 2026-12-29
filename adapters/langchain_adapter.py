"""
LangChain and LangGraph: check tool calls before they run (needs langchain-core).

  from adapters.langchain_adapter import AgentWallCallback, guarded_tool

  # Every tool the agent runs, sync or async:
  agent.invoke(inputs, config={"callbacks": [AgentWallCallback(agent_id="my-agent")]})

  # One tool, and its output is cleaned of injection patterns too:
  safe = guarded_tool(my_tool, agent_id="my-agent")

A blocked call raises PermissionError and the tool does not run. A callback cannot change what a
tool returns; use guarded_tool for that.
"""
import ast
import functools
import uuid

from langchain_core.callbacks import (
    BaseCallbackHandler,  # vibeaudit: ignore[QA007] optional integration, not needed by the core proxy
)
from langchain_core.tools import BaseTool

from adapters.transport import check, clean


class AgentWallCallback(BaseCallbackHandler):
    raise_error = True  # LangChain logs and ignores handler errors unless this is set: the tool would still run
    run_inline  = True  # decide before the tool starts, also in async runs

    def __init__(self, session_id: str | None = None, agent_id: str = "langchain-agent"):
        self.session_id = session_id or str(uuid.uuid4())
        self.agent_id   = agent_id

    def on_tool_start(self, serialized, input_str, *, inputs=None, **kwargs):
        if inputs is None:  # a single-string tool, or a version that only passes str(dict)
            try:
                inputs = ast.literal_eval(input_str)
            except (ValueError, SyntaxError):
                inputs = input_str
        check((serialized or {}).get("name") or kwargs.get("name") or "unknown", inputs, self.session_id, self.agent_id)


def guarded_tool(tool: BaseTool, session_id: str | None = None, agent_id: str = "langchain-agent") -> BaseTool:
    """Check this tool's calls and clean its text output. Returns the same tool."""
    guard = AgentWallCallback(session_id, agent_id)
    tool.callbacks = [*(tool.callbacks or []), guard]

    def cleaned(out):
        return clean(out, tool.name, guard.session_id, agent_id) if isinstance(out, str) else out

    run, arun = tool._run, tool._arun

    @functools.wraps(run)  # keeps the signature LangChain inspects for config and run_manager
    def _run(*args, **kwargs):
        return cleaned(run(*args, **kwargs))

    @functools.wraps(arun)
    async def _arun(*args, **kwargs):
        return cleaned(await arun(*args, **kwargs))

    object.__setattr__(tool, "_run", _run)
    object.__setattr__(tool, "_arun", _arun)
    return tool
