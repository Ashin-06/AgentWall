"""
The audit HMAC chain: one definition, used by every writer and by the verifier.

Each row's chain_hash = HMAC-SHA256(key, prev_hash + "\\n" + canonical(row)), where canonical(row)
is sorted-key JSON of EVERY stored field (arguments, reason and details included) plus a
monotonic sequence number. Editing, deleting, inserting or reordering any row breaks the chain.

  python -m agentwall.audit.chain [path/to.duckdb]    # verify; exit 1 if the chain is broken

The HMAC key lives with the service, so an attacker who holds both the database and the key can
rewrite history, and deleting the newest rows leaves a shorter valid chain. Export the latest chain_hash (or the Merkle root) to storage the host cannot
modify to close that gap.
"""
import hashlib
import hmac
import json
import sys

GENESIS = "GENESIS"
FIELDS = ("seq", "event_id", "session_id", "agent_id", "call_id", "tool_name", "arguments", "verdict",
          "reason", "details", "mitre_id", "source_fmt", "latency_ms", "shadow_block", "key_id", "ts")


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
    data["ts"] = repr(float(data["ts"]))
    data["shadow_block"] = bool(data["shadow_block"])
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def link(key: str, prev_hash: str, row: dict) -> str:
    return hmac.new(key.encode(), (prev_hash + "\n" + canonical(row)).encode(), hashlib.sha256).hexdigest()


COLUMNS = FIELDS + ("prev_hash", "chain_hash")
SELECT_ALL = "SELECT " + ", ".join(COLUMNS) + " FROM audit_events ORDER BY seq NULLS FIRST, ts"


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
    return (f"INSERT INTO audit_events ({', '.join(COLUMNS)}) "
            f"VALUES ({', '.join([placeholder] * len(COLUMNS))})")


def verify_rows(rows, key: str) -> dict:
    """rows: dicts with FIELDS + prev_hash + chain_hash, in seq order. Rows written before the
    full-row chain (seq is NULL or 0) are counted but cannot be verified."""
    legacy, checked, prev = 0, 0, None
    for r in rows:
        if not r.get("seq"):
            legacy += 1
            continue
        if (prev is None and r["seq"] != 1) or (prev is not None and (
                r["seq"] != prev["seq"] + 1 or r["prev_hash"] != prev["chain_hash"])):
            return {"ok": False, "checked": checked, "legacy": legacy, "event_id": r["event_id"],
                    "problem": "a row is missing, inserted or reordered before this event"}
        if not hmac.compare_digest(link(key, r["prev_hash"], r), r["chain_hash"]):
            return {"ok": False, "checked": checked, "legacy": legacy, "event_id": r["event_id"],
                    "problem": "this event's stored fields do not match its chain hash"}
        checked, prev = checked + 1, r
    return {"ok": True, "checked": checked, "legacy": legacy, "head": prev["chain_hash"] if prev else None}


def verify_con(con, key: str) -> dict:
    rows = con.execute(SELECT_ALL).fetchall()
    return verify_rows([dict(zip(COLUMNS, r)) for r in rows], key)


def main(argv=None):
    import duckdb
    from agentwall.audit.schema import DB_PATH, HMAC_KEY
    path = (argv or sys.argv[1:] or [DB_PATH])[0]
    con = duckdb.connect(path, read_only=True)
    try:
        r = verify_con(con, HMAC_KEY)
    finally:
        con.close()
    if r["ok"]:
        print(f"OK: {r['checked']} events verified, chain head {r['head']}"
              + (f"; {r['legacy']} older events predate the full-row chain" if r["legacy"] else ""))
        return 0
    print(f"TAMPERED: {r['problem']} (event {r['event_id']}, after {r['checked']} verified events)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
