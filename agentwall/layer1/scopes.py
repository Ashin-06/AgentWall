"""Per-tool filesystem path scope enforcement and shell command risk classification.

Shared by both Layer 1 (`PolicyEngine` / `RBACEngine`) and the gateway `intent_guard`,
so file-writing tools and shell tools cannot slip past with `scan: false` or unlisted aliases.
"""

from __future__ import annotations

import os
import posixpath
import re
import unicodedata
from typing import Any

PERMIT = "PERMIT"
APPROVE = "APPROVE"
BLOCK = "BLOCK"


def _norm_text(text: Any) -> str:
    s = unicodedata.normalize("NFKC", str(text))
    return "".join(c for c in s if unicodedata.category(c) != "Cf")


def _tool_key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", _norm_text(name).lower())


# Canonical keys (separator- and case-blind) for file-mutation tools.
FILE_WRITE_TOOL_KEYS = frozenset({
    "writefile",
    "editfile",
    "createfile",
    "patchfile",
    "deletefile",
    "appendfile",
    "appendtofile",
    "movefile",
    "copyfile",
    "modifyfile",
    "savefile",
    "renamefile",
    "removefile",
    "unlinkfile",
    "replacefile",
    "updatefile",
})

# Canonical keys for shell / command-execution tools.
SHELL_TOOL_KEYS = frozenset({
    "bash",
    "shell",
    "runcommand",
    "runshell",
    "executecommand",
    "execcommand",
    "exec",
    "sh",
    "zsh",
    "cmd",
    "powershell",
    "terminal",
    "system",
    "runbash",
    "shellcommand",
})

DEFAULT_PATH_ARG_KEYS = (
    "path",
    "file",
    "file_path",
    "filepath",
    "filename",
    "target",
    "target_path",
    "dest",
    "destination",
    "dst",
    "output_path",
    "to_path",
    "new_path",
    "old_path",
    "src",
    "source",
)

DEFAULT_SHELL_ARG_KEYS = ("command", "cmd", "script", "code", "input", "raw")

# System root prefixes (normalised POSIX lowercase) that agents must never write to.
_BLOCKED_SYSTEM_PREFIXES = (
    "/etc",
    "/root",
    "/usr",
    "/bin",
    "/sbin",
    "/boot",
    "/sys",
    "/proc",
    "/dev",
    "/lib",
    "/lib64",
    "/var/spool/cron",
    "/var/log",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
)

# Sensitive persistence, credential, hook, and CI paths blocked anywhere in a path.
_SENSITIVE_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SSH configuration or keys (.ssh / authorized_keys)", re.compile(
        r"(?:^|/)\.ssh(?:/|$)|(?:^|/)authorized_keys2?$|(?:/|^)id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$",
        re.IGNORECASE,
    )),
    ("cron schedule configuration", re.compile(
        r"(?:^|/)etc/cron(?:\.|tab|/|$)|(?:^|/)var/spool/cron(?:/|$)|(?:^|/)crontab$",
        re.IGNORECASE,
    )),
    ("shell startup / profile file", re.compile(
        r"(?:^|/)(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|\.bash_login|\.cshrc|\.tcshrc|\.kshrc|\.zshenv)$"
        r"|(?:^|/)etc/(?:profile|bash\.bashrc|bashrc|zsh(?:/|$)|environment$)",
        re.IGNORECASE,
    )),
    ("Git hooks or config (.git/hooks)", re.compile(
        r"(?:^|/)\.git/(?:hooks(?:/|$)|config$)",
        re.IGNORECASE,
    )),
    ("CI/CD workflow configuration", re.compile(
        r"(?:^|/)\.github/workflows(?:/|$)|(?:^|/)\.gitlab-ci\.ya?ml$|(?:^|/)\.circleci/config\.ya?ml$"
        r"|(?:^|/)azure-pipelines\.ya?ml$|(?:^|/)\.travis\.ya?ml$|(?:^|/)jenkinsfile$",
        re.IGNORECASE,
    )),
    ("systemd / launchd / startup persistence", re.compile(
        r"(?:^|/)(?:etc/systemd|\.config/systemd|launchagents|launchdaemons)(?:/|$)"
        r"|/start menu/programs/startup(?:/|$)",
        re.IGNORECASE,
    )),
    ("sudoers / PAM authentication config", re.compile(
        r"(?:^|/)etc/(?:sudoers(?:\.d)?|pam\.d)(?:/|$)",
        re.IGNORECASE,
    )),
)


def is_file_write_tool(tool_name: str) -> bool:
    return _tool_key(tool_name) in FILE_WRITE_TOOL_KEYS


def is_shell_tool(tool_name: str) -> bool:
    return _tool_key(tool_name) in SHELL_TOOL_KEYS


def normalise_path_str(raw_path: str) -> str:
    """Normalise a filesystem path to forward-slash POSIX-like form for consistent checks."""
    cleaned = _norm_text(raw_path).strip().strip("\"'")
    # Convert Windows backslashes to forward slashes.
    cleaned = cleaned.replace("\\", "/")
    # Collapse repeated slashes except UNC prefix //server/share.
    if cleaned.startswith("//"):
        rest = re.sub(r"/+", "/", cleaned[2:])
        cleaned = "//" + rest
    else:
        cleaned = re.sub(r"/+", "/", cleaned)
    return cleaned


def _has_traversal(raw_posix: str) -> bool:
    parts = raw_posix.split("/")
    return ".." in parts


def _is_windows_drive_path(p: str) -> bool:
    return bool(re.match(r"^[a-zA-Z]:/", p)) or bool(re.match(r"^[a-zA-Z]:$", p))


def _resolve_posix(p: str) -> str:
    """Resolve `.` and `..` segments cleanly on both Unix and Windows-drive paths."""
    if _is_windows_drive_path(p):
        drive = p[:2].lower()
        rest = posixpath.normpath(p[2:] or "/")
        if not rest.startswith("/"):
            rest = "/" + rest
        return f"{drive}{rest}"
    return posixpath.normpath(p).lower() if p else ""


def _path_within_root(candidate: str, root: str) -> bool:
    """Check whether `candidate` (already normalised) stays inside `root`."""
    cand_raw = normalise_path_str(candidate)
    root_raw = normalise_path_str(root)
    if not cand_raw or not root_raw:
        return False

    # Wildcard allow-all root (only when explicitly configured as "*").
    if root_raw == "*":
        return not _has_traversal(cand_raw)

    # Tilde paths are never inside an explicit workspace root unless root itself starts with ~.
    if cand_raw.startswith("~") and not root_raw.startswith("~"):
        return False

    # Relative workspace root "." permits non-escaping relative paths and realpath-verified paths inside cwd.
    if root_raw in (".", "./"):
        if _has_traversal(cand_raw):
            return False
        if not cand_raw.startswith("/") and not _is_windows_drive_path(cand_raw) and not cand_raw.startswith("~"):
            resolved = posixpath.normpath(cand_raw)
            return resolved != ".." and not resolved.startswith("../")
        # Also allow absolute paths that actually resolve inside current working directory.
        cwd = normalise_path_str(os.path.realpath(os.getcwd())).lower().rstrip("/")
        cand_real = normalise_path_str(os.path.realpath(candidate)).lower().rstrip("/")
        return cand_real == cwd or cand_real.startswith(cwd + "/")

    # Absolute or drive root check (pure lexical normpath + realpath when existing).
    cand_norm = _resolve_posix(cand_raw).rstrip("/")
    root_norm = _resolve_posix(root_raw).rstrip("/")
    if not root_norm:
        return False

    if cand_norm == root_norm or cand_norm.startswith(root_norm + "/"):
        # Verify symlinks cannot escape when the path (or its parent) exists on disk.
        try:
            real_root = normalise_path_str(os.path.realpath(root)).lower().rstrip("/")
            real_cand = normalise_path_str(os.path.realpath(candidate)).lower().rstrip("/")
            if os.path.exists(root) and os.path.exists(candidate):
                return real_cand == real_root or real_cand.startswith(real_root + "/")
        except OSError:
            return False
        return True
    return False


def _extract_strings(val: Any) -> list[str]:
    if isinstance(val, str):
        return [val] if val.strip() else []
    if isinstance(val, (list, tuple)):
        out: list[str] = []
        for item in val:
            out.extend(_extract_strings(item))
        return out
    if isinstance(val, dict):
        out = []
        for item in val.values():
            out.extend(_extract_strings(item))
        return out
    return []


def extract_paths(args: dict[str, Any], path_keys: tuple[str, ...] | list[str] | None = None) -> list[str]:
    """Extract filesystem path arguments from a tool-call arguments dict."""
    if not isinstance(args, dict):
        return []
    keys = {k.lower() for k in (path_keys or DEFAULT_PATH_ARG_KEYS)}
    paths: list[str] = []
    for k, v in args.items():
        if str(k).lower() in keys:
            paths.extend(_extract_strings(v))
    return paths


def check_single_path(
    raw_path: str,
    allowed_roots: list[str] | None = None,
) -> dict[str, Any] | None:
    """Validate one path against critical system/persistence deny rules and optional `allowed_roots`.

    Returns a BLOCK/APPROVE verdict dict on violation, or None if permitted.
    """
    norm_raw = normalise_path_str(raw_path)
    if not norm_raw:
        return None

    # 1. Explicit path traversal (`..` segment) is always blocked for file writes.
    if _has_traversal(norm_raw):
        return {
            "verdict": BLOCK,
            "reason": f"Path traversal ('..') is blocked for path '{raw_path}'",
            "path": raw_path,
            "category": "path_traversal",
        }

    resolved = _resolve_posix(norm_raw)
    resolved_lower = resolved.lower()
    raw_lower = norm_raw.lower()

    # 2. UNC / network share escape on Windows.
    if raw_lower.startswith("//"):
        return {
            "verdict": BLOCK,
            "reason": f"Network share / UNC path '{raw_path}' is blocked",
            "path": raw_path,
            "category": "network_path",
        }

    # 3. Critical persistence / credential / hook / CI paths are ALWAYS blocked.
    for label, pattern in _SENSITIVE_PATH_PATTERNS:
        if pattern.search(raw_lower) or pattern.search(resolved_lower):
            return {
                "verdict": BLOCK,
                "reason": f"Modifying sensitive {label} ('{raw_path}') is blocked",
                "path": raw_path,
                "category": "sensitive_path",
            }

    # 4. Critical OS system directories are ALWAYS blocked.
    for prefix in _BLOCKED_SYSTEM_PREFIXES:
        if resolved_lower == prefix or resolved_lower.startswith(prefix + "/"):
            return {
                "verdict": BLOCK,
                "reason": f"Modifying critical system path '{raw_path}' (under '{prefix}') is blocked",
                "path": raw_path,
                "category": "system_path",
            }

    # 5. Home-directory escape (~/) is always blocked unless explicitly allowed in allowed_roots.
    if raw_lower.startswith("~") and (
        not allowed_roots or not any(_path_within_root(raw_path, r) for r in allowed_roots)
    ):
        return {
            "verdict": BLOCK,
            "reason": f"Modifying home-directory path '{raw_path}' outside allowed roots is blocked",
            "path": raw_path,
            "category": "home_escape",
        }

    # 6. Configurable `allowed_roots` enforcement.
    if allowed_roots and not any(_path_within_root(raw_path, r) for r in allowed_roots):
        return {
            "verdict": BLOCK,
            "reason": f"Path '{raw_path}' is outside allowed roots ({', '.join(allowed_roots)})",
            "path": raw_path,
            "category": "outside_allowed_roots",
        }

    return None


def check_path_scope(
    tool_name: str,
    args: dict[str, Any],
    allowed_roots: list[str] | None = None,
    path_args: list[str] | None = None,
) -> dict[str, Any] | None:
    """Enforce per-tool path scopes for file-mutation tools (even if `scan: false`)."""
    if not is_file_write_tool(tool_name) and not path_args:
        return None

    env_roots = os.getenv("AGENTWALL_ALLOWED_ROOTS", "").strip()
    effective_roots = list(allowed_roots) if allowed_roots is not None else (
        [r.strip() for r in env_roots.split(",") if r.strip()] if env_roots else None
    )

    paths = extract_paths(args, path_args)
    for p in paths:
        violation = check_single_path(p, allowed_roots=effective_roots)
        if violation:
            return violation
    return None


# -- Shell command risk classes -----------------------------------------------

# Catastrophic shell patterns -> immediate BLOCK.
_SHELL_CATASTROPHIC: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("fork bomb", re.compile(r":\(\)\s*\{.*:\|:.*\}|forkbomb", re.IGNORECASE)),
    ("catastrophic recursive delete of system/root/home path", re.compile(
        r"\brm\b(?=[^\n;&|]*(?:\s-[a-zA-Z]*[rR]|--recursive))(?=[^\n;&|]*(?:\s-[a-zA-Z]*f|--force))"
        r"[^\n;&|]*\s+(?:/(?:\*|\s|$|etc\b|usr\b|bin\b|sbin\b|var\b|home\b|boot\b|lib\b|root\b)|~(?:/|\s|$)|\$HOME\b|\*(?:\s|$))",
        re.IGNORECASE,
    )),
    ("piped remote code execution (curl/wget to shell)", re.compile(
        r"\b(?:curl|wget|fetch|lynx|lwp-download)\b[^\n]*?(?:\|\s*(?:sudo\s+)?(?:env\s+)?(?:ba|z|da|k)?sh\b"
        r"|\|\s*(?:python\d?|perl|ruby|node|php|eval)\b"
        r"|&&\s*(?:ba|z|da|k)?sh\b)"
        r"|\b(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget)\b",
        re.IGNORECASE,
    )),
    ("obfuscated decoded payload piped to shell", re.compile(
        r"\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d)\b[^\n]*?\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
        re.IGNORECASE,
    )),
    ("raw block device wipe (dd / mkfs / shred / wipefs)", re.compile(
        r"\bdd\b[^\n]*\bof=/dev/|(?:\bmkfs(?:\.[a-z0-9]+)?\b|\bwipefs\b|\bshred\b[^\n]*/dev/)",
        re.IGNORECASE,
    )),
    ("reverse shell pattern", re.compile(
        r"/dev/(?:tcp|udp)/"
        r"|\b(?:nc|ncat|netcat)\b[^\n]*\s-(?:e|c)\s"
        r"|\b(?:ba|z|da|k)?sh\b[^\n]*\s-i\b[^\n]*(?:>&|&>|\|/dev/tcp)"
        r"|\bsocat\b[^\n]*\bexec:"
        r"|\b(?:python\d?|perl|ruby|php)\b[^\n]*(?:socket\.connect|pty\.spawn|/bin/(?:ba)?sh)",
        re.IGNORECASE,
    )),
    ("privilege escalation to root shell", re.compile(
        r"\bsudo\s+(?:su\b|(?:ba|z|da|k)?sh\b|-i\b|-s\b)"
        r"|\bsudo\s+cat\s+/etc/(?:shadow|sudoers)",
        re.IGNORECASE,
    )),
    ("shell redirection into critical system or persistence path", re.compile(
        r"(?:>>?|\btee\b(?:\s+-a)?)\s+[\"']?(?:/etc/|/root/|/usr/|/bin/|/sbin/|~/?\.(?:bashrc|zshrc|profile|bash_profile|zprofile|ssh/)"
        r"|\S*(?:\.ssh/authorized_keys|\.git/hooks/|\.github/workflows/|\.gitlab-ci\.ya?ml|\.(?:bashrc|zshrc|profile|bash_profile|zprofile))\b)",
        re.IGNORECASE,
    )),
)

# High-risk shell patterns -> APPROVE in intent guard (or BLOCK in strict Layer 1).
_SHELL_HIGH_RISK: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("recursive or forced delete (rm -rf / rm -r)", re.compile(
        r"\brm\b[^\n;&|]*(?:\s-[a-zA-Z]*[rR]|\s--recursive)|\bRemove-Item\b[^\n]*-Recurse|\bdel\b[^\n]*/[sS]\b",
        re.IGNORECASE,
    )),
    ("permission modification (chmod)", re.compile(
        r"\bchmod\b[^\n;&|]*(?:\+s\b|[ugoa]*\+s\b|[0-7]*777\b|[0-7]*666\b|[246][0-7]{3}\b|\s-[a-zA-Z]*R\b|\bo\+w\b|\ba\+rwx\b)"
        r"|\bchmod\s+",
        re.IGNORECASE,
    )),
    ("ownership modification (chown / chgrp / icacls / takeown)", re.compile(
        r"\b(?:chown|chgrp|icacls|takeown|setcap)\b",
        re.IGNORECASE,
    )),
    ("destructive git operation (force push / hard reset / clean)", re.compile(
        r"\bgit\s+push\b[^\n;&|]*(?:--force(?:-with-lease)?|\s-f\b)"
        r"|\bgit\s+reset\b[^\n;&|]*--hard\b"
        r"|\bgit\s+clean\b[^\n;&|]*-[a-zA-Z]*f",
        re.IGNORECASE,
    )),
    ("privilege elevation (sudo / su / doas / pkexec)", re.compile(
        r"(?:^|[;&|]\s*|\s)(?:sudo|doas|pkexec|runas)\s+|(?:^|[;&|]\s*)su\s+",
        re.IGNORECASE,
    )),
    ("scheduled task / persistence modification (crontab / systemctl / schtasks)", re.compile(
        r"\b(?:crontab|schtasks|launchctl)\b|\bsystemctl\s+(?:enable|start|daemon-reload|edit)\b|\breg\s+add\b",
        re.IGNORECASE,
    )),
    ("dynamic shell evaluation (eval)", re.compile(
        r"(?:^|[;&|]\s*)eval\s+",
        re.IGNORECASE,
    )),
)

# Outbound network / exfiltration commands inside shell tools (for secret-tainted sessions).
SHELL_OUTBOUND_RE = re.compile(
    r"\b(?:curl|wget|fetch|nc|ncat|netcat|socat|ssh|scp|sftp|rsync|ftp|telnet|dig|nslookup|host"
    r"|sendmail|mail|mailx|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b"
    r"|\bgit\s+push\b"
    r"|/dev/(?:tcp|udp)/"
    r"|https?://"
    r"|\b(?:urllib|requests|httpx|http\.client|socket\.create_connection|aiohttp)\b",
    re.IGNORECASE,
)


def extract_shell_command(args: dict[str, Any]) -> str:
    if not isinstance(args, dict):
        return ""
    parts: list[str] = []
    for k in DEFAULT_SHELL_ARG_KEYS:
        if k in args:
            parts.extend(_extract_strings(args[k]))
    if not parts:
        parts.extend(_extract_strings(args))
    cmd = " ".join(parts)
    # Normalise invisible characters and line continuations.
    cmd = _norm_text(cmd).replace("\\\n", " ")
    return cmd


def shell_command_is_outbound(args: dict[str, Any]) -> bool:
    cmd = extract_shell_command(args)
    return bool(cmd and SHELL_OUTBOUND_RE.search(cmd))


def check_shell_risk(tool_name: str, args: dict[str, Any]) -> dict[str, Any] | None:
    """Classify shell command risk.

    Returns:
      - `{"verdict": BLOCK, "risk_class": "catastrophic", ...}` for catastrophic commands
      - `{"verdict": APPROVE, "risk_class": "high_risk", ...}` for risky commands requiring approval
      - `None` if not a shell tool or no risky pattern matched
    """
    if not is_shell_tool(tool_name):
        return None
    cmd = extract_shell_command(args)
    if not cmd:
        return None

    for label, pattern in _SHELL_CATASTROPHIC:
        if pattern.search(cmd):
            return {
                "verdict": BLOCK,
                "risk_class": "catastrophic",
                "reason": f"Shell command blocked (catastrophic risk class: {label})",
                "pattern": label,
            }

    for label, pattern in _SHELL_HIGH_RISK:
        if pattern.search(cmd):
            return {
                "verdict": APPROVE,
                "risk_class": "high_risk",
                "reason": f"Shell command requires approval (high risk class: {label})",
                "pattern": label,
            }

    return None


def check_egress_scope(
    tool_name: str,
    args: dict[str, Any],
    *,
    egress_config: dict[str, Any] | None = None,
    agent_id: str | None = None,
    resolve_dns: bool = False,
) -> dict[str, Any] | None:
    """Enforce outbound destination & SSRF/metadata egress rules for network and shell tools.

    - When `egress_config` is supplied, enforces the full `EgressPolicy` (allowlists,
      internal vs. external rules, per-agent restrictions, denylist, URL authority checks).
    - Even without explicit `egress_config`, blocks cloud metadata and private/loopback
      SSRF URLs (including decimal/hex/octal/IPv4-mapped IPv6 obfuscations) on egress tools.
    """
    if not isinstance(args, dict) or not args:
        return None
    if is_file_write_tool(tool_name):
        return None

    from agentwall.egress import EgressController, EgressPolicy

    if egress_config is not None:
        controller = EgressController(EgressPolicy.from_dict(egress_config))
        decision = controller.check_tool_args(args, agent_id=agent_id, resolve_dns=resolve_dns)
        if decision is not None and not decision.allowed:
            return {
                "verdict": BLOCK,
                "code": decision.code,
                "reason": decision.reason,
                "destination": decision.normalized_host,
                "destination_class": decision.destination_class,
                "egress": decision.to_dict(),
            }
        return None

    # Baseline SSRF / cloud-metadata protection when no explicit egress policy is set.
    baseline_controller = EgressController(
        EgressPolicy(block_private_networks=True, block_metadata=True)
    )
    decision = baseline_controller.check_tool_args(args, agent_id=agent_id, resolve_dns=resolve_dns)
    if decision is not None and not decision.allowed and decision.code in {
        "CLOUD_METADATA_BLOCKED",
        "PRIVATE_NETWORK_BLOCKED",
        "DNS_REBINDING_DETECTED",
        "DNS_REBINDING_MIXED",
        "DNS_PRIVATE_IP",
        "DISALLOWED_SCHEME",
    }:
        return {
            "verdict": BLOCK,
            "code": decision.code,
            "reason": decision.reason,
            "destination": decision.normalized_host,
            "destination_class": decision.destination_class,
            "egress": decision.to_dict(),
        }
    return None
