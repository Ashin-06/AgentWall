"""
The audit HMAC chain: one definition, used by every writer and by the verifier.

Each row's chain_hash = HMAC-SHA256(key, prev_hash + "\\n" + canonical(row)), where canonical(row)
is sorted-key JSON of EVERY stored field (arguments, reason and details included) plus a
monotonic sequence number. Editing, deleting, inserting or reordering any row breaks the chain.

  python -m agentwall.audit.chain [path/to.duckdb] [--anchor heads.jsonl] [--public-key pub.pem]

To prevent a compromised host holding the symmetric HMAC key from rewriting history, configure
an Ed25519 checkpoint signing key (`AGENTWALL_ED25519_PRIVATE_KEY`) and external anchor target
(`AGENTWALL_CHECKPOINT_ANCHOR` / `AGENTWALL_AUDIT_ANCHOR` / `AGENTWALL_CHECKPOINT_WEBHOOK`).
An external auditor verifies the signed checkpoints using ONLY the Ed25519 public key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys

GENESIS = "GENESIS"
FIELDS = (
    "seq", "event_id", "session_id", "agent_id", "call_id", "tool_name", "arguments", "verdict",
    "reason", "details", "mitre_id", "source_fmt", "latency_ms", "shadow_block", "key_id", "ts",
)


def _json_field(v):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def canonical(row: dict) -> str:
    data = {f: row.get(f) for f in FIELDS}
    data["arguments"] = _json_field(data["arguments"])
    data["details"] = _json_field(data["details"])
    data["latency_ms"] = round(float(data["latency_ms"] or 0), 6)
    data["ts"] = repr(float(data["ts"] or 0.0))
    data["shadow_block"] = bool(data["shadow_block"])
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def link(key: str, prev_hash: str, row: dict) -> str:
    return hmac.new(key.encode(), (prev_hash + "\n" + canonical(row)).encode(), hashlib.sha256).hexdigest()


COLUMNS = FIELDS + ("prev_hash", "chain_hash")
SELECT_ALL = (
    "SELECT seq, event_id, session_id, agent_id, call_id, tool_name, arguments, verdict, "
    "reason, details, mitre_id, source_fmt, latency_ms, shadow_block, key_id, ts, prev_hash, chain_hash "
    "FROM audit_events ORDER BY seq NULLS FIRST, ts"
)

_INSERT_DUCK = (
    "INSERT INTO audit_events "
    "(seq, event_id, session_id, agent_id, call_id, tool_name, arguments, verdict, "
    "reason, details, mitre_id, source_fmt, latency_ms, shadow_block, key_id, ts, prev_hash, chain_hash) "
    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_PG = (
    "INSERT INTO audit_events "
    "(seq, event_id, session_id, agent_id, call_id, tool_name, arguments, verdict, "
    "reason, details, mitre_id, source_fmt, latency_ms, shadow_block, key_id, ts, prev_hash, chain_hash) "
    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
)


def head(con) -> tuple:
    """(seq, chain_hash) of the newest chained row, or (0, last legacy hash or GENESIS)."""
    row = con.execute("SELECT seq, chain_hash FROM audit_events ORDER BY seq DESC NULLS LAST, ts DESC LIMIT 1").fetchone()
    return (int(row[0] or 0), row[1]) if row else (0, GENESIS)


def make_record(key: str, prev: tuple, **fields) -> dict:
    """The next row after `prev` = (seq, chain_hash): all fields, prev_hash and chain_hash."""
    rec = {**fields, "seq": prev[0] + 1, "prev_hash": prev[1]}
    rec["chain_hash"] = link(key, prev[1], rec)
    return rec


def insert_sql(placeholder: str = "?") -> str:
    if placeholder == "%s":
        return _INSERT_PG
    if placeholder == "?":
        return _INSERT_DUCK
    raise ValueError(f"Unsupported SQL placeholder: {placeholder!r}")


def anchor(rec: dict, path=None) -> dict | None:
    """Append the new chain head to AGENTWALL_AUDIT_ANCHOR / AGENTWALL_CHECKPOINT_ANCHOR.

    When `AGENTWALL_ED25519_PRIVATE_KEY` is configured, emits an Ed25519 signed checkpoint
    (still preserving top-level `seq` and `chain_hash`) and optionally posts to
    `AGENTWALL_CHECKPOINT_WEBHOOK`.
    """
    from agentwall.audit import checkpoints

    target_path = path or os.getenv("AGENTWALL_CHECKPOINT_ANCHOR") or os.getenv("AGENTWALL_AUDIT_ANCHOR")
    webhook_url = os.getenv("AGENTWALL_CHECKPOINT_WEBHOOK")
    priv_key = checkpoints.load_configured_private_key()

    if priv_key is not None and (target_path or webhook_url):
        cp = checkpoints.sign_checkpoint(rec["seq"], rec["chain_hash"], priv_key)
        checkpoints.anchor_checkpoint(cp, anchor_path=target_path, webhook_url=webhook_url)
        return cp

    if target_path:
        entry = {"seq": rec["seq"], "chain_hash": rec["chain_hash"]}
        with open(target_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry
    return None


def _anchored_heads(path) -> list:
    if not path or not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def check_anchor(con, path, public_key_path=None) -> dict:
    """Every exported head must still be in the database at its sequence number, and every
    committed event must be anchored. `unanchored` counts events committed after the last
    exported head (a crash between commit and export, or an export that failed).

    If `public_key_path` is provided, also verifies the Ed25519 signature of every checkpoint.
    """
    if public_key_path:
        from agentwall.audit import checkpoints

        pub = checkpoints.load_public_key(public_key_path)
        res = checkpoints.verify_checkpoint_log(path, pub, con=con)
        if not res["ok"]:
            return res
        heads = _anchored_heads(path)
        top = con.execute("SELECT max(seq) FROM audit_events").fetchone()[0] or 0
        last = max((h["seq"] for h in heads), default=0)
        return {"ok": True, "anchored": res["checked"], "unanchored": max(0, top - last)}
    heads = _anchored_heads(path)
    for h in heads:
        row = con.execute("SELECT chain_hash FROM audit_events WHERE seq = ?", [h["seq"]]).fetchone()
        if not row or row[0] != h["chain_hash"]:
            return {"ok": False, "problem": f"anchored event seq {h['seq']} is missing or was rewritten"}
    top = con.execute("SELECT max(seq) FROM audit_events").fetchone()[0] or 0
    last = max((h["seq"] for h in heads), default=0)
    return {"ok": True, "anchored": len(heads), "unanchored": max(0, top - last)}


def catch_up_anchor(con, path=None) -> int:
    """Export the heads of committed events the anchor file is missing (the database is the outbox:
    every row past the last anchored seq is pending). Run at startup, before new writes."""
    path = path or os.getenv("AGENTWALL_AUDIT_ANCHOR")
    if not path:
        return 0
    last = max((h["seq"] for h in _anchored_heads(path)), default=0)
    rows = con.execute("SELECT seq, chain_hash FROM audit_events WHERE seq > ? ORDER BY seq", [last]).fetchall()
    for seq, chain_hash in rows:
        anchor({"seq": seq, "chain_hash": chain_hash}, path)
    return len(rows)


def keyring() -> dict:
    """{key_id: key} for verification: the active AGENTWALL_HMAC_KEY under AGENTWALL_KEY_ID, plus
    retired keys from AGENTWALL_HMAC_KEYS ("v1:oldkey,v2:olderkey"). Rotate by moving the current
    key into AGENTWALL_HMAC_KEYS under its id and setting a new key and id; old rows keep their
    key_id and are never rewritten."""
    from agentwall.audit.schema import KEY_ID, get_hmac_key

    ring = {}
    for item in os.getenv("AGENTWALL_HMAC_KEYS", "").split(","):
        kid, sep, key = item.strip().partition(":")
        if sep and kid and key:
            ring[kid] = key
    ring[os.getenv("AGENTWALL_KEY_ID", KEY_ID)] = get_hmac_key()
    return ring


def verify_rows(rows, key) -> dict:
    """rows: dicts with FIELDS + prev_hash + chain_hash, in seq order. `key` is one key or a
    keyring {key_id: key}; each row is checked with the key its key_id names. Rows written
    before the full-row chain (seq is NULL or 0) are counted but cannot be verified."""
    legacy, checked, prev = 0, 0, None
    for r in rows:
        if not r.get("seq"):
            legacy += 1
            continue
        if (prev is None and r["seq"] != 1) or (
            prev is not None and (r["seq"] != prev["seq"] + 1 or r["prev_hash"] != prev["chain_hash"])
        ):
            return {
                "ok": False, "checked": checked, "legacy": legacy, "event_id": r["event_id"],
                "problem": "a row is missing, inserted or reordered before this event",
            }
        k = key.get(r["key_id"]) if isinstance(key, dict) else key
        if k is None:
            return {
                "ok": False, "checked": checked, "legacy": legacy, "event_id": r["event_id"],
                "problem": f"no verification key for key_id '{r['key_id']}' (add it to AGENTWALL_HMAC_KEYS)",
            }
        if not hmac.compare_digest(link(k, r["prev_hash"], r), r["chain_hash"]):
            return {
                "ok": False, "checked": checked, "legacy": legacy, "event_id": r["event_id"],
                "problem": "this event's stored fields do not match its chain hash",
            }
        checked, prev = checked + 1, r
    return {"ok": True, "checked": checked, "legacy": legacy, "head": prev["chain_hash"] if prev else None}


def verify_con(con, key) -> dict:
    rows = con.execute(SELECT_ALL).fetchall()
    return verify_rows([dict(zip(COLUMNS, r)) for r in rows], key)


def main(argv=None):
    from pathlib import Path

    import duckdb

    try:
        from dotenv import load_dotenv

        for candidate in (Path.cwd() / ".env", Path.cwd() / ".agentwall" / "keys" / "agentwall.env"):
            if candidate.is_file():
                load_dotenv(candidate, override=False)
    except ImportError:
        pass

    from agentwall.audit.schema import DB_PATH

    args = list(sys.argv[1:] if argv is None else argv)
    anchor_path = None
    public_key_path = None
    if "--anchor" in args:
        i = args.index("--anchor")
        anchor_path = args[i + 1]
        del args[i: i + 2]
    if "--public-key" in args:
        i = args.index("--public-key")
        public_key_path = args[i + 1]
        del args[i: i + 2]

    con = duckdb.connect((args or [DB_PATH])[0], read_only=True)
    try:
        r = verify_con(con, keyring())
        a = check_anchor(con, anchor_path, public_key_path=public_key_path) if anchor_path and r["ok"] else None
    finally:
        con.close()
    if a and not a["ok"]:
        print(f"TAMPERED: {a['problem']}")
        return 1
    if r["ok"]:
        print(
            f"OK: {r['checked']} events verified, chain head {r['head']}"
            + (f"; {r['legacy']} older events predate the full-row chain" if r["legacy"] else "")
            + (f"; all {a['anchored']} anchored heads present" if a else "")
            + (f"; WARNING {a['unanchored']} committed events not yet anchored" if a and a.get("unanchored") else "")
        )
        return 0
    print(f"TAMPERED: {r['problem']} (event {r['event_id']}, after {r['checked']} verified events)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
