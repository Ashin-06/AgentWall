print("[Audit] [BOOT] AgentWall Loading...")

# Load .env BEFORE any other imports so all modules see the env vars
import os
import hmac
import secrets

from dotenv import load_dotenv
_env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
if os.path.exists(_env_path):
    load_dotenv(_env_path, override=False)
    print(f"[Config] Loaded .env from {_env_path}")

import asyncio
import json
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, HTTPException, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from agentwall.proxy import AgentWallProxy
from agentwall import intent_guard, tool_pins
from agentwall.audit.schema import init_db
from agentwall.shadow import ShadowMode
from agentwall.auth import require_auth, create_jwt, AUTH_ENABLED, JWT_TTL
from agentwall.metrics import MetricsRegistry
from pydantic import BaseModel
from typing import Optional, Dict, Any
from collections import defaultdict
import time


# Global rate limiters
login_attempts = defaultdict(list)
LOGIN_MAX_FAILURES = int(os.getenv("AGENTWALL_LOGIN_MAX_FAILURES", "5"))  # per IP per minute


# --- Request/Response Schemas ------------------------------------------------
class LoginRequest(BaseModel):
    password: str

class InterceptRequest(BaseModel):
    session_id: str
    agent_id: str
    call_id: str
    tool_name: str
    arguments: Dict[str, Any]
    source_fmt: Optional[str] = "unknown"
    context: Optional[str] = None

class OutputRequest(BaseModel):
    output: str
    session_id: Optional[str] = None
    agent_id: Optional[str] = None
    tool_name: Optional[str] = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    from agentwall.auth import validate_production_config
    validate_production_config()
    # Initialize DB
    init_db()
    
    # Start background worker for audit queue
    from agentwall.audit.write_queue import DBWriteQueue
    queue = DBWriteQueue.get()
    
    def broadcast_alert(msg):
        for ws in list(active_connections):
            try: asyncio.create_task(ws.send_text(msg))
            except Exception: pass
            
    queue.start(broadcast_cb=broadcast_alert)
    
    # Initialize Security Proxy
    proxy = AgentWallProxy()
    app.state.proxy = ShadowMode(proxy)
    
    # Start System Watcher
    from agentwall.audit.system_watcher import start_system_watcher
    watcher = start_system_watcher(asyncio.get_event_loop())
    
    # Seed metrics
    from agentwall.audit.schema import get_global_stats
    stats = get_global_stats()
    m = MetricsRegistry.get()
    for v, c in stats["verdicts"].items(): m.inc("agentwall_calls_total", {"verdict": v, "agent": "historical", "tool": "historical"}, c)
    for t, c in stats["mitre"].items(): m.inc("agentwall_mitre_hits_total", {"technique": t}, c)
    for t, c in stats["tools"].items(): m.inc("agentwall_tool_calls_total", {"tool": t}, c)
    print("[Metrics] [SEEDING] Successfully recovered historical events.")

    yield

    # Graceful shutdown
    await queue.flush()
    queue.stop()
    watcher.stop()
    print("AgentWall shut down cleanly")

app = FastAPI(title="AgentWall", version="1.0.0", lifespan=lifespan)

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


def canonical_json(body) -> bytes:
    """Sorted JSON bytes. Raises ValueError for what Python parses but cannot store or send on
    (NaN, Infinity, half of a surrogate pair)."""
    return json.dumps(body, sort_keys=True, allow_nan=False, ensure_ascii=False).encode()


class BodyLimit:
    """Reject request bodies over MAX_BODY, whether or not the client declares the length."""
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        declared = dict(scope["headers"]).get(b"content-length", b"0")
        if declared.isdigit() and int(declared) > MAX_BODY:
            return await JSONResponse(status_code=413, content={"detail": "Request body too large"})(scope, receive, send)
        seen = 0

        async def counted():
            nonlocal seen
            msg = await receive()
            seen += len(msg.get("body", b""))
            if seen > MAX_BODY:
                raise HTTPException(status_code=413, detail="Request body too large")
            return msg

        await self.app(scope, counted, send)


app.add_middleware(BodyLimit)

from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, HTMLResponse


_assets = os.path.join(final_static_path, "assets")
if os.path.isdir(_assets):
    app.mount("/assets", StaticFiles(directory=_assets), name="assets")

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
    from agentwall.audit.schema import _conn, _close_conn
    from agentwall.audit.write_queue import DBWriteQueue
    checks = {}
    try:
        con = _conn()
        try:
            con.execute("SELECT 1").fetchone()
        finally:
            _close_conn(con)
        checks["database"] = "ok"
    except Exception as e:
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

active_connections = set()

@app.websocket("/ws/intercept")
async def websocket_endpoint(websocket: WebSocket):
    """Dashboard clients send {"type": "auth", "token": "<admin jwt>"} first; tokens stay out of URLs and logs."""
    import agentwall.auth as auth_config
    await websocket.accept()
    if auth_config.AUTH_ENABLED:
        try:
            msg = json.loads(await asyncio.wait_for(websocket.receive_text(), timeout=5))
            if msg.get("type") != "auth":
                raise ValueError("first message must be auth")
            if auth_config.require_auth_token(str(msg.get("token", ""))).get("sub") != "admin":  # raises on a bad token
                raise ValueError("alerts cover every agent: admin sign-in required")
        except Exception:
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


@app.post("/auth/login")
async def login(req: LoginRequest, request: Request):
    # ponytail: in-process per-IP limit; use a shared store if running several replicas
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    for other in [k for k, v in login_attempts.items() if not v or now - v[-1] >= 60]:
        del login_attempts[other]  # ponytail: O(ips) per login; fine for an admin-only endpoint
    recent = [t for t in login_attempts.get(ip, []) if now - t < 60]
    if len(recent) >= LOGIN_MAX_FAILURES:
        raise HTTPException(status_code=429, detail="Too many failed logins; try again later")
    if hmac.compare_digest(req.password.encode(), ADMIN_PASSWORD.encode()):
        return {"token": create_jwt({"sub": "admin", "role": "admin"}), "expires_in": JWT_TTL}
    login_attempts[ip] = recent + [now]
    raise HTTPException(status_code=401, detail="Invalid password")

@app.post("/intercept")
@app.post("/intercept/langchain")
async def intercept(request: Request, body: Dict[str, Any], auth=Depends(require_auth)):
    from agentwall.interceptor import normalise_raw
    from pydantic import ValidationError
    claimed = body.get("agent_id")  # before normalising, which fills in a default
    try:
        canonical_json(body)
        normalised = normalise_raw(body)
        call = InterceptRequest(**normalised)  # vibeaudit: ignore[BE009] pydantic validation model, nothing is written from it directly
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError, ValidationError):
        raise HTTPException(status_code=422, detail="Invalid tool-call payload")
    # Route through ShadowMode wrapper which handles the evaluation
    payload = call.model_dump()
    from agentwall.auth import resolve_agent
    payload["agent_id"] = resolve_agent(auth, claimed and payload["agent_id"], "default")
    payload["approval_token"] = request.headers.get("X-AgentWall-Approval-Token")
    res = await app.state.proxy.observe(payload)
    return res


def require_admin(auth=Depends(require_auth)):
    """Approvals and everything that shows other agents' activity need the dashboard login (admin JWT):
    an agent's API key must not approve its own calls or read the audit log."""
    import agentwall.auth as auth_config
    if auth_config.AUTH_ENABLED and auth.get("sub") != "admin":
        raise HTTPException(status_code=403, detail="Admin sign-in required")
    return auth


@app.get("/api/audit/verify")
async def audit_verify(auth=Depends(require_admin)):
    """Re-compute the full-row HMAC chain over every stored audit event."""
    from agentwall.audit import chain
    from agentwall.audit.schema import _conn, _close_conn
    con = _conn()
    try:
        return chain.verify_con(con, chain.keyring())  # DuckDB or schema.PGConnection
    finally:
        _close_conn(con)


@app.get("/api/hitl/pending")
async def hitl_pending(auth=Depends(require_admin)):
    from agentwall.hitl.manager import HITLManager
    return HITLManager.instance().pending()


@app.post("/api/hitl/{token}/approve")
async def hitl_approve(token: str, auth=Depends(require_admin)):
    return _hitl_decide(token, True, auth)


@app.post("/api/hitl/{token}/deny")
async def hitl_deny(token: str, auth=Depends(require_admin)):
    return _hitl_decide(token, False, auth)


def _hitl_decide(token: str, approve: bool, auth: dict = None):
    from agentwall.hitl.manager import HITLManager
    if not HITLManager.instance().decide(token, approve, approver=str((auth or {}).get("sub", ""))):
        raise HTTPException(status_code=404, detail="No pending approval with that token")
    tools = HITLManager.instance().approved_tools(token)
    if tools:
        tool_pins.trust(*tools)
    return {"token": token, "status": "APPROVED" if approve else "DENIED"}

@app.post("/intercept/output")
async def sanitise_output(body: OutputRequest, auth=Depends(require_auth)):
    return await app.state.proxy.proxy.sanitise_output(body.model_dump())

@app.get("/api/sessions")
async def list_sessions(limit: int = Query(1000, ge=1, le=1000), auth=Depends(require_admin)):
    from agentwall.audit.schema import get_sessions
    return get_sessions(limit=limit)

@app.get("/api/sessions/{session_id}")
async def get_session_events(session_id: str, limit: int = Query(500, ge=1, le=1000),
                             after: float = Query(None, description="return events after this ts (cursor)"),
                             auth=Depends(require_admin)):
    """Events of a session in time order, at most `limit` per page. For the next page pass the
    last event's `ts` as `after`."""
    from agentwall.audit.schema import get_session_events
    return get_session_events(session_id, limit=limit, after=after)

@app.get("/api/violations")
async def list_violations(limit: int = Query(1000, ge=1, le=1000), auth=Depends(require_admin)):
    from agentwall.audit.schema import get_violations
    return get_violations(limit=limit)

@app.get("/api/risk-scores")
async def get_risk_scores(auth=Depends(require_admin)):
    from agentwall.audit.schema import get_risk_scores
    return get_risk_scores()

@app.get("/api/campaigns")
async def get_campaigns(auth=Depends(require_admin)):
    from agentwall.audit.schema import get_campaigns
    return get_campaigns()

@app.get("/api/mitre-heatmap")
async def get_mitre_heatmap(auth=Depends(require_admin)):
    from agentwall.audit.schema import get_mitre_stats
    return get_mitre_stats()

@app.get("/api/attack-graph")
async def get_attack_graph(auth=Depends(require_admin)):
    return app.state.proxy.proxy.causal.export_graph()

@app.get("/api/security-status")
async def security_status(auth=Depends(require_auth)):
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
async def metrics(auth=Depends(require_auth)):
    return PlainTextResponse(MetricsRegistry.get().export())

@app.get("/api/performance")
async def performance(auth=Depends(require_auth)):
    from agentwall.audit.write_queue import DBWriteQueue
    return MetricsRegistry.get().performance(DBWriteQueue.get().queue_size())

INTENT_POLICY = intent_guard.load_policy()
UPSTREAM_HOSTS = {
    "api.openai.com": "openai",
    "api.anthropic.com": "anthropic",
    "generativelanguage.googleapis.com": "google",
}

# Universal AI Gateway (OpenAI, Claude, Gemini compatible)
@app.post("/v1/chat/completions")
@app.post("/v1/messages")
@app.post("/v1/proxy/{target_host:path}")
async def universal_gateway(request: Request, target_host: str = "api.openai.com", auth=Depends(require_auth)):
    from agentwall import gateway
    from agentwall.auth import resolve_agent
    import hashlib
    import uuid
    try:
        body = await request.json()
        request_sha = hashlib.sha256(canonical_json(body)).hexdigest()
    except (ValueError, RecursionError):
        raise HTTPException(status_code=400, detail="The request body is not valid JSON")
    agent_id = resolve_agent(auth, request.headers.get("X-AgentWall-Agent"), "browser_intercept")
    session_id = request.headers.get("X-AgentWall-Session") or f"SESS_{uuid.uuid4().hex}"  # unguessable default

    # Identify protocol. The upstream key is attached to the forwarded request, so the
    # /v1/proxy target host must be a known provider, never caller-chosen (SSRF / key leak).
    host = target_host.split("/", 1)[0].lower()
    if host not in UPSTREAM_HOSTS:
        raise HTTPException(status_code=400, detail="Unsupported upstream host")
    protocol = UPSTREAM_HOSTS[host]
    if request.url.path == "/v1/messages": protocol = "anthropic"
    if protocol == "google" and not gateway.GOOGLE_PATH.fullmatch(target_host):
        raise HTTPException(status_code=400, detail="Only models/{model}:generateContent is supported: other methods could not be checked")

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
        headers = {"x-api-key": api_key,
                   "anthropic-version": request.headers.get("anthropic-version", "2023-06-01")}
        if request.headers.get("anthropic-beta"):
            headers["anthropic-beta"] = request.headers["anthropic-beta"]
    else:
        url = f"https://{target_host}"
        headers = {"x-goog-api-key": api_key}

    # An approved call is released from the response it was held in; the model is not asked again.
    approval = request.headers.get("X-AgentWall-Approval-Token")
    hitl = app.state.proxy.proxy.hitl
    held_response = hitl.held_response(approval, session_id, agent_id, request_sha)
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
        raise HTTPException(status_code=502, detail="The provider's response could not be checked")
    # Intent guard first: deterministic, so a call the user never asked for is stopped even if
    # every model-based layer is fooled.
    for i, (name, args) in enumerate(resp_calls):
        if i in approved:
            continue
        try:
            intent = intent_guard.check_body(protocol, view, [(name, args)], INTENT_POLICY)
        except Exception as e:  # fail closed: a guard error denies the call, never lets it through
            intent = {"verdict": "BLOCK", "reason": f"intent guard error, call denied ({type(e).__name__})",
                      "tool": name, "arguments": args, "evidence": {}}
        if not intent:
            continue
        held_call = {"session_id": session_id, "agent_id": agent_id, "tool_name": name, "arguments": args}
        # An admin approved this exact call (same session, agent, tool and arguments): it may run, once.
        if intent["verdict"] == "APPROVE" and approval and hitl.consume(approval, held_call):
            approval = None
            approved.add(i)
            continue
        # Visible decision: the stopped call, why, and the untrusted passage it came from go to the
        # caller and to the audit log / SOC dashboard feed.
        held = intent["verdict"] == "APPROVE"
        token = hitl.request(held_call, intent["reason"]) if held else None
        event = await app.state.proxy.proxy._finalise(
            held_call, "BLOCK", ("Held for approval: " if held else "Blocked: ") + intent["reason"],
            {"intent_guard": {"verdict": intent["verdict"], "evidence": intent["evidence"],
                              "approval_token": token, "policy_sha256": INTENT_POLICY.get("sha256")}},
            "T1566", time.perf_counter())
        err = {"type": "agentwall_needs_approval" if held else "agentwall_blocked",
               "message": intent["reason"], "tool": name, "arguments": args,
               "evidence": intent["evidence"], "event_id": (event or {}).get("event_id")}
        if held:
            err.update(_hold(hitl, token, held_call, request_sha, data, approved))
        return JSONResponse(status_code=403, content={"error": err})
    blocked = await gateway.check_calls(observe, session_id, agent_id, resp_calls, f"gw_resp_{int(time.time())}_",
                                        approval=approval, approved=approved)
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


def _hold(hitl, token, call, request_sha, data, approved) -> dict:
    """Keep the response for the approval to release; the error fields that tell the caller how."""
    hitl.hold_response(token, request_sha, data, approved)
    return {"approval_token": token, "session_id": call["session_id"], "call_sha256": hitl.call_sha(token),
            "approve": (f"An admin approves with POST /api/hitl/{token}/approve; then resend the same request with headers "
                        f"X-AgentWall-Session: {call['session_id']} and X-AgentWall-Approval-Token. The token works once, "
                        "for this exact call.")}


def _gateway_block(event: dict):
    return JSONResponse(status_code=403, content={"error": {
        "type": "agentwall_blocked", "message": event["reason"], "tool": event["tool_name"],
        "event_id": event["event_id"], "mitre_id": event.get("mitre_id")}})

# Transparent Proxy Handler (DISABLED to restore VS Code connectivity)
# @app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
# async def catchall_proxy(request: Request, path: str):
#     if any(path.startswith(x) for x in ["api", "auth", "ws", "assets", "metrics", "health", "v1"]):
#         raise HTTPException(status_code=404)
#     import httpx
#     method = request.method
#     url = str(request.url)
#     headers = dict(request.headers)
#     body = await request.body()
#     from agentwall.audit.system_watcher import get_likely_agent
#     agent_id = get_likely_agent()
#     session_id = f"PROXY_{int(time.time())}"
#     from agentwall.audit.write_queue import DBWriteQueue
#     await DBWriteQueue.get().write((
#         session_id, agent_id, f"px_{int(time.time())}", "proxy_request",
#         {"url": url, "method": method}, "AUDIT", 
#         f"Transparent Intercept: {method} request to {url}", 
#         {"headers": headers}, "T1090", "proxy", 0, False, "http"
#     ))
#     async with httpx.AsyncClient() as client:
#         try:
#             headers.pop("host", None)
#             resp = await client.request(method, url, content=body, headers=headers, follow_redirects=True, timeout=30.0)
#             return JSONResponse(status_code=resp.status_code, content=resp.json() if "json" in resp.headers.get("content-type", "") else resp.text)
#         except Exception as e:
#             return JSONResponse(status_code=502, content={"error": str(e)})

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.getenv("AGENTWALL_HOST", "127.0.0.1"), port=8000)
