"""
CrewAI: check every tool call an agent makes, through CrewAI's own tool-call hooks (crewai 1.x).

  from adapters.crewai_adapter import guard_crewai
  guard_crewai(agent_id="my-crew")   # before crew.kickoff()

A blocked call does not run and the agent is told so; text output is cleaned of injection patterns.
"""
import uuid

from adapters.transport import check, clean


def guard_crewai(session_id: str | None = None, agent_id: str = "crewai-agent") -> str:
    """Register the hooks for this process; returns the session id."""
    # An ImportError must reach the caller: skipping it would leave every tool call unchecked.
    from crewai.hooks import (  # vibeaudit: ignore[QA007] optional integration
        register_after_tool_call_hook,
        register_before_tool_call_hook,
    )
    sid = session_id or str(uuid.uuid4())

    def before(ctx):
        try:
            check(ctx.tool_name, ctx.tool_input, sid, agent_id)
        except Exception as e:  # noqa: BLE001 — CrewAI ignores hook errors and runs the tool; only False blocks it
            print(f"[AgentWall] {ctx.tool_name} not run: {e}")
            return False
        return None

    def after(ctx):
        if not isinstance(ctx.tool_result, str):
            return None
        try:
            return clean(ctx.tool_result, ctx.tool_name, sid, agent_id)
        except Exception as e:  # noqa: BLE001 — fail closed: withhold output if sanitisation fails
            return f"[AgentWall] output withheld, it could not be checked: {e}"

    register_before_tool_call_hook(before)
    register_after_tool_call_hook(after)
    return sid


patch_crewai = guard_crewai  # the old name
