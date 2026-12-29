"""Ed25519 asymmetric signed audit checkpoints and independent public-key verification.

HMAC chains prevent tampering by someone without the HMAC key, but a compromised host
holding the symmetric HMAC key could rewrite the log and recompute the chain.
Ed25519 signed checkpoints let AgentWall sign periodic (or per-write) chain-head
checkpoints with a private key and anchor them externally (append-only file or webhook);
an independent auditor verifies checkpoints using ONLY the Ed25519 public key.
"""

from __future__ import annotations

import base64
import getpass
import json
import os
import platform
import shutil
import socket
import subprocess  # nosec B404
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

CHECKPOINT_VERSION = 1
CHECKPOINT_ALG = "Ed25519"


def default_node_id() -> str:
    return os.getenv("AGENTWALL_NODE_ID") or socket.gethostname() or "agentwall-node"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Generate an Ed25519 keypair and return `(private_pem, public_pem)`."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def restrict_file_permissions(path: str | Path) -> list[str]:
    """Apply `0600` permissions on POSIX; best-effort owner-only ACL on Windows.

    Returns a list of warnings (empty on full success).
    """
    p = Path(path)
    warnings: list[str] = []
    if os.name == "posix":
        os.chmod(p, 0o600)
        return warnings

    # Windows: best-effort icacls restricting to current user; never crash if restricted.
    try:
        os.chmod(p, 0o600)
    except OSError as exc:
        warnings.append(f"chmod 0600 warning on {p}: {exc}")

    try:
        user = getpass.getuser()
    except (OSError, KeyError):
        user = ""
    if platform.system() == "Windows" and user:
        icacls_exe = shutil.which("icacls") or str(
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe"
        )
        try:
            # Resolved system icacls executable with fixed arguments and shell=False.
            res = subprocess.run(  # nosec B603
                [icacls_exe, str(p), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if res.returncode != 0:
                warnings.append(f"icacls returned {res.returncode} for {p}: {res.stderr.strip()}")
        except (OSError, subprocess.SubprocessError) as exc:
            warnings.append(f"Could not apply Windows ACL to {p}: {exc}")
    return warnings


def load_private_key(source: str | Path | bytes) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file path or raw PEM bytes/string."""
    if isinstance(source, bytes):
        raw = source
    elif isinstance(source, Path) or (isinstance(source, str) and "-----BEGIN" not in source):
        raw = Path(source).read_bytes()
    else:
        raw = source.encode("utf-8")
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Provided private key is not an Ed25519 private key")
    return key


def load_public_key(source: str | Path | bytes) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a PEM file path or raw PEM bytes/string."""
    if isinstance(source, bytes):
        raw = source
    elif isinstance(source, Path) or (isinstance(source, str) and "-----BEGIN" not in source):
        raw = Path(source).read_bytes()
    else:
        raw = source.encode("utf-8")
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Provided public key is not an Ed25519 public key")
    return key


def canonical_checkpoint_payload(checkpoint: dict[str, Any]) -> bytes:
    """Deterministic canonical JSON bytes covered by the Ed25519 signature."""
    payload = {
        "alg": CHECKPOINT_ALG,
        "chain_hash": str(checkpoint["chain_hash"]),
        "node_id": str(checkpoint["node_id"]),
        "seq": int(checkpoint["seq"]),
        "timestamp": str(checkpoint["timestamp"]),
        "version": int(checkpoint.get("version", CHECKPOINT_VERSION)),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_checkpoint(
    seq: int,
    chain_hash: str,
    private_key: Ed25519PrivateKey,
    node_id: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Create and sign a chain-head checkpoint using an Ed25519 private key."""
    record: dict[str, Any] = {
        "version": CHECKPOINT_VERSION,
        "alg": CHECKPOINT_ALG,
        "seq": int(seq),
        "chain_hash": str(chain_hash),
        "timestamp": timestamp or utc_now_iso(),
        "node_id": node_id or default_node_id(),
    }
    sig = private_key.sign(canonical_checkpoint_payload(record))
    record["signature"] = base64.b64encode(sig).decode("ascii")
    return record


def verify_checkpoint(checkpoint: dict[str, Any], public_key: Ed25519PublicKey) -> dict[str, Any]:
    """Verify a single signed checkpoint using ONLY the Ed25519 public key."""
    required = ("seq", "chain_hash", "timestamp", "node_id", "signature")
    missing = [k for k in required if k not in checkpoint]
    if missing:
        return {"ok": False, "problem": f"missing required checkpoint fields: {', '.join(missing)}"}
    if checkpoint.get("alg") not in (None, CHECKPOINT_ALG):
        return {"ok": False, "problem": f"unsupported checkpoint algorithm: {checkpoint.get('alg')}"}
    try:
        sig = base64.b64decode(str(checkpoint["signature"]), validate=True)
        payload = canonical_checkpoint_payload(checkpoint)
        public_key.verify(sig, payload)
    except (ValueError, TypeError, InvalidSignature) as exc:
        return {"ok": False, "problem": f"invalid Ed25519 checkpoint signature ({type(exc).__name__})"}
    return {
        "ok": True,
        "seq": int(checkpoint["seq"]),
        "chain_hash": str(checkpoint["chain_hash"]),
        "timestamp": str(checkpoint["timestamp"]),
        "node_id": str(checkpoint["node_id"]),
    }


def verify_checkpoint_log(
    log_path: str | Path,
    public_key: Ed25519PublicKey,
    con: Any = None,
) -> dict[str, Any]:
    """Verify every Ed25519 signed checkpoint in a JSONL file using ONLY the public key.

    Also verifies non-decreasing sequence numbers (detects rollback) and, if a DB
    connection `con` is supplied, confirms each checkpoint matches `audit_events`.
    """
    p = Path(log_path)
    if not p.is_file():
        return {"ok": False, "problem": f"checkpoint log not found: {p}", "checked": 0}

    checked = 0
    prev_seq = -1
    last_head: str | None = None
    with open(p, encoding="utf-8") as f:
        for line_no, raw_line in enumerate(f, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                cp = json.loads(line)
            except json.JSONDecodeError as exc:
                return {"ok": False, "problem": f"line {line_no}: invalid JSON ({exc})", "checked": checked}
            res = verify_checkpoint(cp, public_key)
            if not res["ok"]:
                return {"ok": False, "problem": f"line {line_no}: {res['problem']}", "checked": checked}
            seq = res["seq"]
            if seq < prev_seq:
                return {
                    "ok": False,
                    "problem": f"line {line_no}: sequence rollback ({seq} < {prev_seq})",
                    "checked": checked,
                }
            if con is not None:
                row = con.execute("SELECT chain_hash FROM audit_events WHERE seq = ?", [seq]).fetchone()
                if not row or row[0] != res["chain_hash"]:
                    return {
                        "ok": False,
                        "problem": f"line {line_no}: database missing or modified anchored seq {seq}",
                        "checked": checked,
                    }
            prev_seq = seq
            last_head = res["chain_hash"]
            checked += 1

    if checked == 0:
        return {"ok": False, "problem": "checkpoint log is empty", "checked": 0}
    return {"ok": True, "checked": checked, "last_seq": prev_seq, "head": last_head}


def anchor_checkpoint(
    checkpoint: dict[str, Any],
    anchor_path: str | Path | None = None,
    webhook_url: str | None = None,
) -> None:
    """Persist a signed checkpoint to an append-only file and/or external HTTP webhook."""
    target_path = anchor_path or os.getenv("AGENTWALL_CHECKPOINT_ANCHOR") or os.getenv("AGENTWALL_AUDIT_ANCHOR")
    if target_path:
        p = Path(target_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(checkpoint, sort_keys=True) + "\n")

    url = webhook_url or os.getenv("AGENTWALL_CHECKPOINT_WEBHOOK")
    if url:
        import httpx

        try:
            resp = httpx.post(url, json=checkpoint, timeout=5.0)
            if resp.status_code >= 400:
                print(f"[Audit] [WARNING] Checkpoint anchor webhook returned HTTP {resp.status_code}")
        except httpx.HTTPError as exc:
            print(f"[Audit] [WARNING] Checkpoint anchor webhook failed: {exc}")


def load_configured_private_key() -> Ed25519PrivateKey | None:
    """Return the configured Ed25519 private key from env, or None if not configured."""
    key_path = os.getenv("AGENTWALL_ED25519_PRIVATE_KEY")
    if key_path and Path(key_path).is_file():
        return load_private_key(key_path)
    pem_inline = os.getenv("AGENTWALL_ED25519_PRIVATE_KEY_PEM")
    if pem_inline:
        return load_private_key(pem_inline)
    return None
