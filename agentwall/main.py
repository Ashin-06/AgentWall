from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import secrets
import time
import urllib.parse
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from typing import Any

from dotenv import load_dotenv

# Load .env and `agentwall init` env file BEFORE importing internal modules
_env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
if os.path.exists(_env_path):
    load_dotenv(_env_path, override=False)
_init_env_path = os.path.join(os.getcwd(), ".agentwall", "keys", "agentwall.env")
if os.path.exists(_init_env_path):
    load_dotenv(_init_env_path, override=False)

from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ValidationError

from agentwall import intent_guard, tool_pins
from agentwall.audit.schema import get_global_stats, init_db
from agentwall.auth import (
    AUTH_ENABLED,
    JWT_TTL,
    SESSION_COOKIE_NAME,
    create_jwt,
    is_production,
    require_auth,
    resolve_agent,
    validate_startup_config,
    verify_cookie_csrf,
)
from agentwall.metrics import MetricsRegistry
from agentwall.proxy import AgentWallProxy
from agentwall.sessions import SessionOwnerStore
from agentwall.shadow import ShadowMode

logger = logging.getLogger("agentwall.main")

# Global rate limiters
login_attempts: defaultdict[str, list[float]] = defaultdict(list)
LOGIN_MAX_FAILURES = int(os.getenv("AGENTWALL_LOGIN_MAX_FAILURES", "5"))  # per IP per minute


# --- Request/Response Schemas ------------------------------------------------
class LoginRequest(BaseModel):
    password: str


class InterceptRequest(BaseModel):
    session_id: str
    agent_id: str
    call_id: str
    tool_name: str
    arguments: dict[str, Any]
    source_fmt: str | None = "unknown"
    context: str | None = None


class OutputRequest(BaseModel):
    output: str
    session_id: str | None = None
    agent_id: str | None = None
    tool_name: str | None = None


class RevokeRequest(BaseModel):
    reason: str = ""


@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_startup_config()
    # Initialize DB
    init_db()

    # Start background worker for audit queue
    from agentwall.audit.write_queue import DBWriteQueue

    queue = DBWriteQueue.get()

    def broadcast_alert(msg: str) -> None:
        for ws in list(active_connections):
            try:
                asyncio.create_task(ws.send_text(msg))
            except RuntimeError as exc:
                logger.debug("Skipping websocket broadcast: %s", exc)

    queue.start(broadcast_cb=broadcast_alert)

    # Initialize Security Proxy
    proxy = AgentWallProxy()
    app.state.proxy = ShadowMode(proxy)

    # Start System Watcher
    from agentwall.audit.system_watcher import start_system_watcher

    watcher = start_system_watcher(asyncio.get_event_loop())

    # Seed metrics
    stats = get_global_stats()
    m = MetricsRegistry.get()
    for v, c in stats["verdicts"].items():
        m.inc("agentwall_calls_total", {"verdict": v, "agent": "historical", "tool": "historical"}, c)
    for t, c in stats["mitre"].items():
        m.inc("agentwall_mitre_hits_total", {"technique": t}, c)
    for t, c in stats["tools"].items():
        m.inc("agentwall_tool_calls_total", {"tool": t}, c)

    yield

    # Graceful shutdown
    await queue.flush()
    queue.stop()
    watcher.stop()


app = FastAPI(title="AgentWall", version="2.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    # The dashboard is served from this origin; other origins must be listed explicitly.
    allow_origins=[o.strip() for o in os.getenv("AGENTWALL_CORS_ORIGINS", "").split(",") if o.strip()],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static Dashboard Mount
root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
dashboard_dist = os.path.join(root_dir, "dashboard", "dist")
final_static_path = dashboard_dist if os.path.exists(dashboard_dist) else os.path.join(os.path.dirname(__file__), "static")
print(f"[Dashboard] Serving from: {final_static_path}")

MAX_BODY = int(os.getenv("AGENTWALL_MAX_BODY_BYTES", str(10 * 1024 * 1024)))


def canonical_json(body: Any) -> bytes:
    """Sorted JSON bytes. Raises ValueError for what Python parses but cannot store or send on
    (NaN, Infinity, half of a surrogate pair)."""
    return json.dumps(body, sort_keys=True, allow_nan=False, ensure_ascii=False).encode()


class BodyLimit:
    """Reject request bodies over MAX_BODY, whether or not the client declares the length."""

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        declared = dict(scope["headers"]).get(b"content-length", b"0")
        if declared.isdigit() and int(declared) > MAX_BODY:
            return await JSONResponse(status_code=413, content={"detail": "Request body too large"})(scope, receive, send)
        seen = 0

        async def counted() -> Any:
            nonlocal seen
            msg = await receive()
            seen += len(msg.get("body", b""))
            if seen > MAX_BODY:
                raise HTTPException(status_code=413, detail="Request body too large")
            return msg

        await self.app(scope, counted, send)


app.add_middleware(BodyLimit)

_assets = os.path.join(final_static_path, "assets")
if os.path.isdir(_assets):
    app.mount("/assets", StaticFiles(directory=_assets), name="assets")


_AUTH_DEP = Depends(require_auth)
_LIMIT_QUERY = Query(1000, ge=1, le=1000)


def require_admin(auth=_AUTH_DEP):
    """HITL and audit admin endpoints need admin JWT; an agent's API key must not approve its own calls."""
    import agentwall.auth as auth_config

    if auth_config.AUTH_ENABLED and auth.get("sub") != "admin":
        raise HTTPException(status_code=403, detail="Admin sign-in required")
    return auth


_ADMIN_DEP = Depends(require_admin)


@app.get("/")
async def root():
    index = os.path.join(final_static_path, "index.html")
    if not os.path.exists(index):
        return HTMLResponse("<html><body><h1>AgentWall</h1><p>Dashboard build not found.</p></body></html>")
    return FileResponse(index)


@app.get("/health")
async def health():
    """Liveness: the process is up. Use /ready for routing traffic."""
    return {"status": "ok"}


@app.get("/ready")
async def ready():
    """Readiness: AgentWall can enforce and audit. 503 if the audit database is unreachable, the
    audit writer is not running or backed up, or the intent policy is not loaded."""
    from agentwall.audit.schema import _close_conn, _conn
    from agentwall.audit.write_queue import DBWriteQueue

    checks: dict[str, str] = {}
    try:
        con = _conn()
        try:
            con.execute("SELECT 1").fetchone()
        finally:
            _close_conn(con)
        checks["database"] = "ok"
    except Exception as e:  # noqa: BLE001 — readiness probe must return 503 on driver errors (duckdb/psycopg2)
        checks["database"] = f"error: {type(e).__name__}"
    q = DBWriteQueue.get()
    task = getattr(q, "_task", None)
    if task is None or task.done():
        checks["audit_writer"] = "not running"
    elif q.queue_size() > 5000:
        checks["audit_writer"] = f"backed up ({q.queue_size()} pending)"
    else:
        checks["audit_writer"] = "ok"
    checks["intent_policy"] = "off" if INTENT_POLICY.get("off") else ("ok" if INTENT_POLICY.get("tools") else "missing")
    ok = all(v in ("ok", "off") for v in checks.values())
    return JSONResponse(status_code=200 if ok else 503, content={"ready": ok, "checks": checks})


active_connections: set[WebSocket] = set()


@app.websocket("/ws/intercept")
async def websocket_endpoint(websocket: WebSocket):
    """Authenticates via admin HttpOnly session cookie (same-origin) or first message {"type": "auth", "token": "<admin jwt>"}."""
    import agentwall.auth as auth_config

    await websocket.accept()
    if auth_config.AUTH_ENABLED:
        cookie_auth = None
        try:
            cookie_auth = auth_config.verify_websocket_cookie(websocket)
            if cookie_auth is not None and cookie_auth.get("sub") != "admin":
                raise HTTPException(status_code=403, detail="alerts cover every agent: admin sign-in required")
        except HTTPException:
            await websocket.close(code=4003)
            return
        if cookie_auth is None:
            try:
                msg = json.loads(await asyncio.wait_for(websocket.receive_text(), timeout=5))
                if msg.get("type") != "auth":
                    raise ValueError("first message must be auth")
                if auth_config.require_auth_token(str(msg.get("token", ""))).get("sub") != "admin":
                    raise ValueError("alerts cover every agent: admin sign-in required")
            except (HTTPException, asyncio.TimeoutError, ValueError, TypeError, json.JSONDecodeError, WebSocketDisconnect):
                await websocket.close(code=4003)
                return
    active_connections.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        active_connections.discard(websocket)


ADMIN_PASSWORD = os.getenv("AGENTWALL_ADMIN_PASSWORD") or secrets.token_urlsafe(12)
if not os.getenv("AGENTWALL_ADMIN_PASSWORD"):
    # Dev only: production refuses to start without AGENTWALL_ADMIN_PASSWORD (auth.validate_production_config).
    print(f"[Security] AGENTWALL_ADMIN_PASSWORD is not set. Dashboard password for this run: {ADMIN_PASSWORD}")  # vibeaudit: ignore[SEC010] one-time generated dev password, never a configured secret


def _use_secure_cookie(request: Request) -> bool:
    return (
        is_production()
        or request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https"
    )


@app.post("/auth/login")
async def login(req: LoginRequest, request: Request):
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    for other in [k for k, v in login_attempts.items() if not v or now - v[-1] >= 60]:
        del login_attempts[other]
    recent = [t for t in login_attempts.get(ip, []) if now - t < 60]
    if len(recent) >= LOGIN_MAX_FAILURES:
        raise HTTPException(status_code=429, detail="Too many failed logins; try again later")
    if hmac.compare_digest(req.password.encode(), ADMIN_PASSWORD.encode()):
        token = create_jwt({"sub": "admin", "role": "admin"})
        response = JSONResponse(
            content={"token": token, "access_token": token, "expires_in": JWT_TTL}
        )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=token,
            max_age=JWT_TTL,
            httponly=True,
            samesite="strict",
            secure=_use_secure_cookie(request),
            path="/",
        )
        return response
    login_attempts[ip] = recent + [now]
    raise HTTPException(status_code=401, detail="Invalid password")


@app.post("/auth/logout")
async def logout(request: Request):
    if request.cookies.get(SESSION_COOKIE_NAME):
        verify_cookie_csrf(request)
    response = JSONResponse(content={"status": "logged_out"})
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
        secure=_use_secure_cookie(request),
    )
    return response


@app.get("/auth/me")
async def auth_me(auth=_AUTH_DEP):
    import agentwall.auth as auth_config

    return {
        "authenticated": True,
        "sub": auth.get("sub"),
        "role": auth.get("role"),
        "auth_enabled": auth_config.AUTH_ENABLED,
    }


@app.post("/intercept")
@app.post("/intercept/langchain")
async def intercept(request: Request, body: dict[str, Any], auth=_AUTH_DEP):
    from agentwall.interceptor import normalise_raw

    claimed = body.get("agent_id")  # before normalising, which fills in a default
    try:
        canonical_json(body)
        normalised = normalise_raw(body)
        call = InterceptRequest(**normalised)  # vibeaudit: ignore[BE009] pydantic validation model, nothing is written from it directly
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError, ValidationError):
        raise HTTPException(status_code=422, detail="Invalid tool-call payload") from None

    payload = call.model_dump()
    payload["agent_id"] = resolve_agent(auth, claimed and payload["agent_id"], "default")
    SessionOwnerStore.instance().claim_or_verify(payload["session_id"], auth)
    payload["approval_token"] = request.headers.get("X-AgentWall-Approval-Token")
    payload["policy_sha256"] = str(body.get("policy_sha256") or INTENT_POLICY.get("sha256") or "")
    if "tool_def_sha256" in body:
        payload["tool_def_sha256"] = str(body.get("tool_def_sha256") or "")
    if "delegation_chain" in body:
        payload["delegation_chain"] = body.get("delegation_chain")
    if "delegated_by" in body:
        payload["delegated_by"] = body.get("delegated_by")
    if "tool_schema" in body:
        payload["tool_schema"] = body.get("tool_schema")

    res = await app.state.proxy.observe(payload)

    # Track session-level secret taint for direct /intercept secret-source calls too.
    if res.get("verdict") != "BLOCK" and not INTENT_POLICY.get("off"):
        raw_args = " ".join(str(v) for v in (payload.get("arguments") or {}).values())
        if intent_guard.is_secret_source_call(payload["tool_name"], raw_args, INTENT_POLICY):
            intent_guard.SessionTaintTracker.instance().mark_tainted(payload["session_id"], payload["tool_name"])
    return res


@app.get("/api/audit/verify")
async def audit_verify(auth=_ADMIN_DEP):
    """Re-compute the full-row HMAC chain over every stored audit event."""
    from agentwall.audit import chain
    from agentwall.audit.schema import _close_conn, _conn

    con = _conn()
    try:
        return chain.verify_con(con, chain.keyring())  # DuckDB or schema.PGConnection
    finally:
        _close_conn(con)


@app.post("/api/audit/checkpoint")
@app.get("/api/audit/checkpoint")
async def audit_checkpoint(auth=_ADMIN_DEP):
    """Sign the current audit chain head with Ed25519 and optionally anchor it externally."""
    from agentwall.audit import chain, checkpoints
    from agentwall.audit.schema import _close_conn, _conn

    priv_key = checkpoints.load_configured_private_key()
    if priv_key is None:
        raise HTTPException(
            status_code=503,
            detail="Ed25519 checkpoint key not configured (set AGENTWALL_ED25519_PRIVATE_KEY or run 'python -m agentwall init')",
        )
    con = _conn()
    try:
        seq, chain_hash = chain.head(con)
    finally:
        _close_conn(con)
    cp = checkpoints.sign_checkpoint(seq, chain_hash, priv_key)
    checkpoints.anchor_checkpoint(cp)
    return cp


@app.get("/api/hitl/pending")
async def hitl_pending(auth=_ADMIN_DEP):
    from agentwall.hitl.manager import HITLManager

    return HITLManager.instance().pending()


@app.post("/api/hitl/{token}/approve")
async def hitl_approve(token: str, auth=_ADMIN_DEP):
    return _hitl_decide(token, True, auth)


@app.post("/api/hitl/{token}/deny")
async def hitl_deny(token: str, auth=_ADMIN_DEP):
    return _hitl_decide(token, False, auth)


_REVOKE_BODY = Body(default=None)


@app.post("/api/hitl/{token}/revoke")
async def hitl_revoke(token: str, body: RevokeRequest | None = _REVOKE_BODY, auth=_ADMIN_DEP):
    from agentwall.hitl.manager import HITLManager

    reason = body.reason if body is not None else ""
    if not HITLManager.instance().revoke(token, reason=reason):
        raise HTTPException(status_code=404, detail="No active pending or approved token to revoke")
    return {"token": token, "status": "REVOKED", "reason": reason}


def _hitl_decide(token: str, approve: bool, auth: dict[str, Any] | None = None):
    from agentwall.hitl.manager import HITLManager

    if not HITLManager.instance().decide(token, approve, approver=str((auth or {}).get("sub", ""))):
        raise HTTPException(status_code=404, detail="No pending approval with that token")
    tools = HITLManager.instance().approved_tools(token)
    if tools:
        tool_pins.trust(*tools)
    return {"token": token, "status": "APPROVED" if approve else "DENIED"}


@app.post("/intercept/output")
async def sanitise_output(body: OutputRequest, auth=_AUTH_DEP):
    if body.session_id:
        SessionOwnerStore.instance().claim_or_verify(body.session_id, auth)
    return await app.state.proxy.proxy.sanitise_output(body.model_dump())


@app.get("/api/sessions")
async def list_sessions(limit: int = _LIMIT_QUERY, auth=_ADMIN_DEP):
    from agentwall.audit.schema import get_sessions

    return get_sessions(limit=limit)


_SESSION_LIMIT_QUERY = Query(500, ge=1, le=1000)
_SESSION_AFTER_QUERY = Query(None, description="return events after this ts (cursor)")


@app.get("/api/sessions/{session_id}")
async def get_session_events(
    session_id: str,
    limit: int = _SESSION_LIMIT_QUERY,
    after: float | None = _SESSION_AFTER_QUERY,
    auth=_ADMIN_DEP,
):
    """Events of a session in time order, at most `limit` per page. For the next page pass the
    last event's `ts` as `after`."""
    from agentwall.audit.schema import get_session_events

    SessionOwnerStore.instance().verify_read_access(session_id, auth)
    return get_session_events(session_id, limit=limit, after=after)


@app.get("/api/violations")
async def list_violations(limit: int = _LIMIT_QUERY, auth=_ADMIN_DEP):
    from agentwall.audit.schema import get_violations

    return get_violations(limit=limit)


@app.get("/api/risk-scores")
async def get_risk_scores(auth=_ADMIN_DEP):
    from agentwall.audit.schema import get_risk_scores

    return get_risk_scores()


@app.get("/api/campaigns")
async def get_campaigns(auth=_ADMIN_DEP):
    from agentwall.audit.schema import get_campaigns

    return get_campaigns()


@app.get("/api/mitre-heatmap")
async def get_mitre_heatmap(auth=_ADMIN_DEP):
    from agentwall.audit.schema import get_mitre_stats

    return get_mitre_stats()


@app.get("/api/attack-graph")
async def get_attack_graph(auth=_ADMIN_DEP):
    return app.state.proxy.proxy.causal.export_graph()


@app.get("/api/security-status")
async def security_status(auth=_AUTH_DEP):
    return {
        "authentication_enabled": AUTH_ENABLED,
        "enforcement_mode": "observe" if app.state.proxy.enabled else "enforce",
        "policy_profile": app.state.proxy.proxy._variant,
        "gateway_policy_enforced": True,
        "intent_guard": "off" if INTENT_POLICY.get("off") else "on",
        "intent_policy_sha256": INTENT_POLICY.get("sha256"),
        "intent_unknown_tools": INTENT_POLICY.get("unknown_tools"),
    }


@app.get("/metrics")
async def metrics(auth=_AUTH_DEP):
    return PlainTextResponse(MetricsRegistry.get().export())


@app.get("/api/performance")
async def performance(auth=_AUTH_DEP):
    from agentwall.audit.write_queue import DBWriteQueue

    return MetricsRegistry.get().performance(DBWriteQueue.get().queue_size())


INTENT_POLICY = intent_guard.load_policy()
UPSTREAM_HOSTS = {
    "api.openai.com": "openai",
    "api.anthropic.com": "anthropic",
    "generativelanguage.googleapis.com": "google",
}


def _validate_upstream_target(target_host: str) -> str:
    """Validate that `target_host` targets strictly an allow-listed upstream provider host."""
    if not target_host or "\\" in target_host or "@" in target_host.split("/", 1)[0]:
        raise HTTPException(status_code=400, detail="Unsupported upstream host")
    parsed = urllib.parse.urlparse(f"https://{target_host}")
    host = (parsed.hostname or "").lower()
    if parsed.username or parsed.password or host not in UPSTREAM_HOSTS:
        raise HTTPException(status_code=400, detail="Unsupported upstream host")
    if parsed.port is not None and parsed.port != 443:
        raise HTTPException(status_code=400, detail="Unsupported upstream port")
    return host


# Universal AI Gateway (OpenAI, Claude, Gemini compatible)
@app.post("/v1/chat/completions")
@app.post("/v1/messages")
@app.post("/v1/proxy/{target_host:path}")
async def universal_gateway(request: Request, target_host: str = "api.openai.com", auth=_AUTH_DEP):  # vibeaudit: ignore[AUTH001] authenticated via _AUTH_DEP = Depends(require_auth)
    import hashlib

    from agentwall import gateway

    try:
        body = await request.json()
        request_sha = hashlib.sha256(canonical_json(body)).hexdigest()
    except (ValueError, RecursionError):
        raise HTTPException(status_code=400, detail="The request body is not valid JSON") from None
    agent_id = resolve_agent(auth, request.headers.get("X-AgentWall-Agent"), "browser_intercept")
    session_id = request.headers.get("X-AgentWall-Session") or f"SESS_{uuid.uuid4().hex}"
    SessionOwnerStore.instance().claim_or_verify(session_id, auth)

    # Identify protocol. The upstream key is attached to the forwarded request, so the
    # /v1/proxy target host must be a known provider, never caller-chosen (SSRF / key leak).
    host = _validate_upstream_target(target_host)
    protocol = UPSTREAM_HOSTS[host]
    if request.url.path == "/v1/messages":
        protocol = "anthropic"
    if protocol == "google" and not gateway.GOOGLE_PATH.fullmatch(target_host):
        raise HTTPException(
            status_code=400,
            detail="Only models/{model}:generateContent and :streamGenerateContent are supported: other methods could not be checked",
        )

    # Request: tool calls in the conversation, then the message text as one synthetic call.
    observe = app.state.proxy.observe
    try:
        view = gateway.inspection_view(protocol, body)
        calls = gateway.request_tool_calls(protocol, view)
        texts = gateway.request_text(protocol, view)
        tools = gateway.tool_definitions(protocol, view)
        stream, usage = protocol != "google" and body.get("stream"), (body.get("stream_options") or {}).get("include_usage")
    except gateway.MalformedBody as e:
        raise HTTPException(status_code=400, detail=str(e))
    except (AttributeError, TypeError):
        raise HTTPException(status_code=400, detail=f"The request body does not have the {protocol} format")
    blocked = await gateway.check_calls(observe, session_id, agent_id, calls, f"gw_hist_{int(time.time())}_", history=True)
    if not blocked and texts:
        blocked = await gateway.check_calls(observe, session_id, agent_id, [("llm_request", {"messages": texts})],
                                            f"gw_req_{int(time.time())}_")
    if blocked:
        return _gateway_block(blocked)
    held_tools = tool_pins.check(agent_id, tools)
    if held_tools:
        return await _hold_tools(session_id, agent_id, held_tools)

    api_key = os.getenv("AGENTWALL_UPSTREAM_KEY")
    if not api_key:
        return JSONResponse(status_code=200, content={"message": "AgentWall: Dev Mode Active. No upstream key set."})

    if protocol == "openai":
        url = os.getenv("AGENTWALL_UPSTREAM_URL", "https://api.openai.com/v1/chat/completions")
        headers = {"Authorization": f"Bearer {api_key}"}
    elif protocol == "anthropic":
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": request.headers.get("anthropic-version", "2023-06-01"),
        }
        if request.headers.get("anthropic-beta"):
            headers["anthropic-beta"] = request.headers["anthropic-beta"]
    else:
        url = f"https://{target_host}"
        headers = {"x-goog-api-key": api_key}

    approval_state: dict[str, str | None] = {"token": request.headers.get("X-AgentWall-Approval-Token")}
    hitl = app.state.proxy.proxy.hitl
    taint_tracker = intent_guard.SessionTaintTracker.instance()
    stream_mode = os.getenv("AGENTWALL_STREAM_MODE", "replay").strip().lower()
    use_passthrough = (":streamGenerateContent" in target_host) or (bool(stream) and stream_mode == "passthrough")

    async def evaluate_response_call(
        name: str,
        args: dict[str, Any],
        call_index: int = 0,
        approved: set[int] | None = None,
        hold_data: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if approved is not None and call_index in approved:
            return None
        try:
            intent = intent_guard.check_body(
                protocol,
                view,
                [(name, args)],
                INTENT_POLICY,
                session_id=session_id,
                taint_tracker=taint_tracker,
                agent_id=agent_id,
            )
        except (ValueError, TypeError, KeyError, AttributeError, LookupError, ArithmeticError, RuntimeError, OSError) as e:
            # Fail closed: a guard error denies the call, never lets it through.
            intent = {
                "verdict": "BLOCK",
                "reason": f"intent guard error, call denied ({type(e).__name__})",
                "tool": name,
                "arguments": args,
                "evidence": {},
            }
        if intent:
            policy_sha = str(INTENT_POLICY.get("sha256") or "")
            tool_def_sha = gateway.tool_def_sha256_for_call(protocol, view, name)
            held_call = {
                "session_id": session_id,
                "agent_id": agent_id,
                "tool_name": name,
                "arguments": args,
                "policy_sha256": policy_sha,
                "tool_def_sha256": tool_def_sha,
            }
            if intent["verdict"] == "APPROVE" and approval_state["token"] and hitl.consume(approval_state["token"], held_call):
                approval_state["token"] = None
                if approved is not None:
                    approved.add(call_index)
            else:
                held = intent["verdict"] == "APPROVE"
                token = hitl.request(held_call, intent["reason"]) if held else None
                ig_details: dict[str, Any] = {
                    "verdict": intent["verdict"],
                    "evidence": intent["evidence"],
                    "approval_token": token,
                    "policy_sha256": policy_sha or None,
                    "tool_def_sha256": tool_def_sha or None,
                }
                if intent.get("flow_evidence"):
                    ig_details["flow_evidence"] = intent["flow_evidence"]
                event = await app.state.proxy.proxy._finalise(
                    held_call,
                    "BLOCK",
                    ("Held for approval: " if held else "Blocked: ") + intent["reason"],
                    {"intent_guard": ig_details},
                    "T1566",
                    time.perf_counter(),
                )
                err: dict[str, Any] = {
                    "type": "agentwall_needs_approval" if held else "agentwall_blocked",
                    "message": intent["reason"],
                    "tool": name,
                    "arguments": args,
                    "evidence": intent["evidence"],
                    "event_id": (event or {}).get("event_id"),
                }
                if intent.get("flow_evidence"):
                    err["flow_evidence"] = intent["flow_evidence"]
                if held:
                    if hold_data is not None and token is not None:
                        err.update(_hold(hitl, token, held_call, request_sha, hold_data, approved or set()))
                    else:
                        from agentwall.hitl.manager import fingerprint

                        err["approval_token"] = token
                        err["session_id"] = session_id
                        err["call_sha256"] = fingerprint(held_call)
                        err["approve"] = (
                            f"An admin approves with POST /api/hitl/{token}/approve; then resend the same request "
                            f"with headers X-AgentWall-Session: {session_id} and X-AgentWall-Approval-Token. "
                            "The token works once, for this exact call."
                        )
                return err

        if hold_data is None:
            blocked_resp = await gateway.check_calls(
                observe,
                session_id,
                agent_id,
                [(name, args)],
                f"gw_resp_{int(time.time())}_{call_index}_",
                approval=approval_state["token"],
                approved=approved,
            )
            if blocked_resp:
                return {
                    "type": "agentwall_blocked",
                    "message": blocked_resp["reason"],
                    "tool": blocked_resp["tool_name"],
                    "event_id": blocked_resp["event_id"],
                    "mitre_id": blocked_resp.get("mitre_id"),
                }
        return None

    if use_passthrough:
        status, stream_or_err = await _forward_stream(url, body, headers)
        if status >= 400:
            return JSONResponse(status_code=status, content=stream_or_err)
        sse_call_counter = 0

        async def _eval_sse(name: str, args: dict[str, Any]) -> dict[str, Any] | None:
            nonlocal sse_call_counter
            sse_call_counter += 1
            return await evaluate_response_call(name, args, call_index=sse_call_counter)

        sse_gen = gateway.stream_enforced_sse(
            protocol,
            stream_or_err,
            _eval_sse,
            app.state.proxy.proxy.sanitiser.clean,
        )
        return StreamingResponse(
            sse_gen,
            status_code=status,
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    # An approved call is released from the response it was held in; the model is not asked again.
    held_response = hitl.held_response(approval_state["token"], session_id, agent_id, request_sha)
    if held_response:
        status, (data, approved) = 200, held_response
    else:
        approved = set()  # indexes of this response's calls a human has approved
        # The whole response is needed for the checks, so the provider is never asked to stream.
        status, data = await _forward(url, {k: v for k, v in body.items() if k not in ("stream", "stream_options")}, headers)
    if status >= 400 or not isinstance(data, dict):
        return JSONResponse(status_code=status, content=data)

    # Response: tool calls the model wants executed, then sanitise the text it returns.
    try:
        resp_calls = gateway.response_tool_calls(protocol, data)
    except (AttributeError, TypeError):
        raise HTTPException(status_code=502, detail="The provider's response could not be checked") from None
    # Intent guard first: deterministic, so a call the user never asked for is stopped even if
    # every model-based layer is fooled.
    for i, (name, args) in enumerate(resp_calls):
        err = await evaluate_response_call(name, args, call_index=i, approved=approved, hold_data=data)
        if err is not None:
            return JSONResponse(status_code=403, content={"error": err})
    blocked = await gateway.check_calls(
        observe,
        session_id,
        agent_id,
        resp_calls,
        f"gw_resp_{int(time.time())}_",
        approval=approval_state["token"],
        approved=approved,
    )
    if blocked:
        resp = _gateway_block(blocked)
        token = ((blocked.get("details") or {}).get("hitl") or {}).get("token")
        if token:  # a high-risk capability: held for a human rather than refused
            err = json.loads(resp.body)["error"]
            held_call = {"session_id": session_id, "agent_id": agent_id}
            err["type"] = "agentwall_needs_approval"
            err.update(_hold(hitl, token, held_call, request_sha, data, approved))
            resp = JSONResponse(status_code=403, content={"error": err})
        return resp
    gateway.sanitise_response(protocol, data, app.state.proxy.proxy.sanitiser.clean)
    if stream:
        return Response("".join(gateway.stream_events(protocol, data, usage)), media_type="text/event-stream")
    return JSONResponse(status_code=status, content=data)


async def _hold_tools(session_id, agent_id, held):
    """403 until an admin approves these definitions. Retries reuse the approval already waiting."""
    hitl = app.state.proxy.proxy.hitl
    token = next((e["token"] for e in hitl.pending() if e.get("kind") == "tool_definitions"
                  and e["agent_id"] == agent_id and e["arguments"] == held), None)
    reason = "; ".join(f"tool '{name}': {h['why']}" for name, h in held.items())
    if not token:
        call = {"session_id": session_id, "agent_id": agent_id, "tool_name": "tool_definitions", "arguments": held}
        token = hitl.request(call, reason, kind="tool_definitions")
        await app.state.proxy.proxy._finalise(
            {**call, "arguments": {name: h["why"] for name, h in held.items()}}, "BLOCK", "Held for approval: " + reason,
            {"tool_definitions": {"approval_token": token}}, "T1195", time.perf_counter())
    return JSONResponse(status_code=403, content={"error": {
        "type": "agentwall_tools_changed", "message": reason, "tools": list(held), "approval_token": token,
        "approve": f"An admin compares the definitions in GET /api/hitl/pending and approves with POST /api/hitl/{token}/approve; "
                   "then the same request passes."}})


async def _forward(url: str, body: dict, headers: dict):
    import httpx

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(url, json=body, headers=headers, timeout=httpx.Timeout(600, connect=10))  # vibeaudit: ignore[BE005] url is built from an allow-listed provider host (UPSTREAM_HOSTS); httpx does not follow redirects
    except httpx.HTTPError as e:
        return 502, {"error": {"type": "agentwall_upstream_error", "message": f"The provider did not answer ({type(e).__name__})"}}
    is_json = "json" in resp.headers.get("content-type", "")
    return resp.status_code, resp.json() if is_json else resp.text


async def _forward_stream(url: str, body: dict, headers: dict):
    """Forward a streaming request to an allow-listed upstream provider and yield raw SSE lines."""
    import httpx

    client = httpx.AsyncClient()
    stream_cm = client.stream("POST", url, json=body, headers=headers, timeout=httpx.Timeout(600, connect=10))  # vibeaudit: ignore[BE005] url is built from an allow-listed provider host (UPSTREAM_HOSTS); httpx does not follow redirects
    try:
        resp = await stream_cm.__aenter__()
    except httpx.HTTPError as e:
        await client.aclose()
        return 502, {"error": {"type": "agentwall_upstream_error", "message": f"The provider did not answer ({type(e).__name__})"}}
    except Exception:
        await client.aclose()
        raise

    if resp.status_code >= 400:
        raw_body = await resp.aread()
        ct = resp.headers.get("content-type", "")
        await stream_cm.__aexit__(None, None, None)
        await client.aclose()
        if "json" in ct:
            try:
                return resp.status_code, json.loads(raw_body.decode("utf-8", errors="replace"))
            except ValueError:
                pass
        return resp.status_code, raw_body.decode("utf-8", errors="replace")

    async def _lines():
        try:
            async for line in resp.aiter_lines():
                yield line
        finally:
            await stream_cm.__aexit__(None, None, None)
            await client.aclose()

    return resp.status_code, _lines()


def _hold(hitl, token, call, request_sha, data, approved) -> dict:
    """Keep the response for the approval to release; the error fields that tell the caller how."""
    hitl.hold_response(token, request_sha, data, approved)
    return {
        "approval_token": token,
        "session_id": call["session_id"],
        "call_sha256": hitl.call_sha(token),
        "approve": (
            f"An admin approves with POST /api/hitl/{token}/approve; then resend the same request with headers "
            f"X-AgentWall-Session: {call['session_id']} and X-AgentWall-Approval-Token. The token works once, "
            "for this exact call."
        ),
    }


def _gateway_block(event: dict):
    return JSONResponse(
        status_code=403,
        content={
            "error": {
                "type": "agentwall_blocked",
                "message": event["reason"],
                "tool": event["tool_name"],
                "event_id": event["event_id"],
                "mitre_id": event.get("mitre_id"),
            }
        },
    )


if __name__ == "__main__":
    from agentwall.cli import main as cli_main

    raise SystemExit(cli_main(["serve"]))
