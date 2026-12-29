"""Path and runtime environment helpers shared across git-clone, editable, and wheel installations."""

from __future__ import annotations

import os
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


def load_runtime_env(base_dir: Path | None = None) -> None:
    """Load `.env` and fill missing or empty values from `agentwall init`'s generated env file.

    Explicit non-empty values in the shell environment or `.env` always take precedence.
    Empty placeholders copied from `.env.example` (e.g. `AGENTWALL_HMAC_KEY=`) are populated
    from `.agentwall/keys/agentwall.env` so `agentwall init` -> `agentwall serve` works out
    of the box.
    """
    try:
        from dotenv import dotenv_values, load_dotenv
    except ImportError:
        return

    root = base_dir or Path.cwd()
    env_candidates = [Path.cwd() / ".env"]
    if root / ".env" not in env_candidates:
        env_candidates.append(root / ".env")
    for env_path in env_candidates:
        if env_path.is_file():
            load_dotenv(env_path, override=False)

    init_candidates = [Path.cwd() / ".agentwall" / "keys" / "agentwall.env"]
    if root / ".agentwall" / "keys" / "agentwall.env" not in init_candidates:
        init_candidates.append(root / ".agentwall" / "keys" / "agentwall.env")
    for init_path in init_candidates:
        if not init_path.is_file():
            continue
        for key, value in dotenv_values(init_path).items():
            if value and not os.environ.get(key, "").strip():
                os.environ[key] = value
