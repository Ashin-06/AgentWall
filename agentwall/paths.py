"""Path resolution helpers shared across git-clone, editable, and wheel installations."""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent


def resolve_config_path(filename: str) -> Path:
    """Locate a shipped config file across source checkouts, cwd overrides, and installed wheels."""
    candidates = (
        _REPO_ROOT / "config" / filename,
        Path.cwd() / "config" / filename,
        Path(sys.prefix) / "share" / "agentwall" / "config" / filename,
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[0]
