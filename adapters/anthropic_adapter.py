"""
Anthropic SDK client that checks every tool call the model returns before you run it.

  client = GuardedClient(agent_id="my-agent")
  response = client.messages_create(model=..., messages=[...], tools=[...])   # PermissionError on a block
  text = client.sanitise_tool_output("read_email", raw)                       # before returning it to the model
"""
import uuid

import anthropic  # vibeaudit: ignore[QA007] optional integration, not needed by the core proxy

from adapters.transport import check, clean


class GuardedClient:
    def __init__(self, agent_id: str = "my-agent", client=None, session_id: str | None = None):
        self._client     = client or anthropic.Anthropic()
        self._agent_id   = agent_id
        self._session_id = session_id or str(uuid.uuid4())

    def messages_create(self, **kwargs):
        if kwargs.get("stream"):
            raise ValueError("stream=True would hand over tool calls before they are checked")
        response = self._client.messages.create(**kwargs)
        for block in response.content:
            if block.type == "tool_use":
                check(block.name, block.input, self._session_id, self._agent_id)
        return response

    def sanitise_tool_output(self, tool_name: str, output: str) -> str:
        """Call this after executing a tool, before returning the result to the model."""
        return clean(output, tool_name, self._session_id, self._agent_id)
