"""Allow running AgentWall CLI with `python -m agentwall`."""

from __future__ import annotations

from agentwall.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
