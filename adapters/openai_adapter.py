"""
OpenAI SDK client that checks every tool call the model returns before you run it.

  from adapters.openai_adapter import GuardedOpenAI
  client = GuardedOpenAI(agent_id="my-agent")
  response = client.chat_completions_create(model=..., messages=[...], tools=[...])  # PermissionError on a block
  text = client.sanitise_output("read_email", raw)                                   # before returning it to the model
"""
import json
import uuid

from openai import OpenAI

from adapters.transport import check, clean


class GuardedOpenAI:
    def __init__(self, agent_id: str = "openai-agent", client=None, session_id: str | None = None):
        self._client     = client or OpenAI()
        self._agent_id   = agent_id
        self._session_id = session_id or str(uuid.uuid4())

    def chat_completions_create(self, **kwargs):
        if kwargs.get("stream"):
            raise ValueError("stream=True would hand over tool calls before they are checked")
        response = self._client.chat.completions.create(**kwargs)
        for choice in response.choices:
            msg = choice.message
            calls = list(msg.tool_calls or []) + [c for c in [getattr(msg, "function_call", None)] if c]
            for call in calls:
                fn = getattr(call, "function", None) or getattr(call, "custom", None) or call
                if isinstance(fn, dict):  # SDKs older than custom tools leave the field as a plain dict
                    name, raw = fn.get("name"), fn.get("arguments", fn.get("input"))
                else:
                    name, raw = fn.name, getattr(fn, "arguments", None) or getattr(fn, "input", None)
                try:
                    args = json.loads(raw or "{}")
                except ValueError:
                    args = {"raw": raw}
                check(name, args, self._session_id, self._agent_id)
        return response

    def sanitise_output(self, tool_name: str, output: str) -> str:
        """Call this after executing a tool, before returning the result to the model."""
        return clean(output, tool_name, self._session_id, self._agent_id)
