"""
Authentication middleware for AgentWall.

Two modes:
  1. API Key   - static secret in header X-AgentWall-Key (for agents/services)
  2. JWT Token - short-lived token for dashboard UI

Generate keys with:
  python -m agentwall init
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time
import urllib.parse

import jwt
from fastapi import Depends, HTTPException, Request, WebSocket
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

SESSION_COOKIE_NAME = "agentwall_session"

# -- Config --------------------------------------------------------------------
# Comma-separated API keys. "agent_id=key" binds a key to one agent identity: requests with that
# key always act as that agent, and no other credential may claim it. A plain "key" is unbound
# (accepted outside production only).
_AGENT_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def parse_keys(raw: str) -> dict[str, str | None]:
    """{key: bound agent id or None}."""
    out: dict[str, str | None] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        agent, sep, key = item.partition("=")
        if sep and _AGENT_ID.match(agent) and key.strip("="):
            out[key] = agent
        elif item:
            out[item] = None
    return out


_RAW_KEYS    = os.getenv("AGENTWALL_API_KEYS", "")
KEY_AGENTS   = parse_keys(_RAW_KEYS)
API_KEYS     = set(KEY_AGENTS)
BOUND_AGENTS = {a for a in KEY_AGENTS.values() if a}

# JWT Configuration
JWT_SECRET: str = os.getenv("AGENTWALL_JWT_SECRET") or ""
if not JWT_SECRET:
    JWT_SECRET = secrets.token_urlsafe(48)
    print("[Security] Using an ephemeral JWT secret; sessions expire on restart.")

JWT_TTL = int(os.getenv("AGENTWALL_JWT_TTL", "3600"))  # seconds

# PRODUCTION DEFAULT: Auth is enabled
AUTH_ENABLED = os.getenv("AGENTWALL_AUTH_ENABLED", "1") == "1"

_bearer = HTTPBearer(auto_error=False)
_BEARER_DEP = Depends(_bearer)


def is_production() -> bool:
    return os.getenv("AGENTWALL_ENV", "").strip().lower() == "production"


def strict_identity_binding() -> bool:
    """True in production or whenever AGENTWALL_STRICT_IDENTITY=1 is set."""
    return is_production() or os.getenv("AGENTWALL_STRICT_IDENTITY", "0").strip().lower() in ("1", "true", "yes")


def valid_api_key(key: str) -> bool:
    """Constant-time comparison against every configured key."""
    return bool(key) and any(hmac.compare_digest(key.encode(), k.encode()) for k in API_KEYS)


def _key_principal(key: str) -> dict:
    agent = next((a for k, a in KEY_AGENTS.items() if hmac.compare_digest(key.encode(), k.encode())), None)
    key_id = hashlib.sha256(key.encode()).hexdigest()[:16]
    return {"sub": "api_key", "key_id": key_id, "key_prefix": key[:8], "agent": agent}


def resolve_agent(auth: dict | None, claimed: str | None, default: str = "unknown_agent") -> str:
    """The agent identity a request may act as.

    - A bound credential (API key or JWT with an `agent` claim) ALWAYS fixes the agent ID;
      claiming any different agent ID is rejected unconditionally with 403.
    - Identities bound to a key cannot be claimed by any other credential.
    - In production (or when AGENTWALL_STRICT_IDENTITY=1), identity binding is mandatory:
      unbound API keys and JWTs without a bound `agent` claim are rejected with 403.
    """
    principal = auth or {}
    bound = principal.get("agent")
    if bound:
        if claimed and claimed != bound:
            raise HTTPException(status_code=403, detail=f"This credential is bound to agent '{bound}'")
        return str(bound)

    if claimed and claimed in BOUND_AGENTS:
        raise HTTPException(status_code=403, detail=f"Agent '{claimed}' can only be used with its own API key")

    if strict_identity_binding() and AUTH_ENABLED and principal.get("auth") != "disabled":
        raise HTTPException(
            status_code=403,
            detail="Mandatory agent identity binding: credential must be bound to an agent identity",
        )

    return claimed or default


def validate_production_config() -> None:
    """Fail startup before serving traffic with known development credentials."""
    if not is_production():
        return
    placeholders = {
        "admin", "admin-password-change-me", "change-this-in-production-1234567890",
        "agentwall-dev-stable-secret-2024", "agentwall_dev_key", "key-1", "key-2", "key-3",
        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abc",
    }
    for name, minimum in (
        ("AGENTWALL_JWT_SECRET", 32),
        ("AGENTWALL_HMAC_KEY", 32),
        ("AGENTWALL_ADMIN_PASSWORD", 16),
    ):
        value = os.getenv(name, "")
        if len(value) < minimum or value in placeholders:
            raise RuntimeError(f"Set a private, strong {name} before starting production")
    keys = parse_keys(os.getenv("AGENTWALL_API_KEYS", ""))
    if any(len(key) < 32 or key in placeholders for key in keys):
        raise RuntimeError("AGENTWALL_API_KEYS contains weak or example credentials")
    if any(agent is None for agent in keys.values()):
        raise RuntimeError("Bind every AGENTWALL_API_KEYS entry to an agent (agent_id=key) in production")
    if not AUTH_ENABLED:
        raise RuntimeError("Authentication must be enabled in production")


def validate_startup_config() -> None:
    """Enforce mandatory startup security checks across all modes.

    - In production (`AGENTWALL_ENV=production`), enforces all strong secret, auth, and
      agent-binding requirements.
    - Outside production, refuses to start without a persistent `AGENTWALL_HMAC_KEY`
      (or `AGENTWALL_HMAC_KEY_FILE`) unless explicitly launched in dev mode
      (`--dev` / `AGENTWALL_DEV_MODE=1`).
    """
    validate_production_config()
    if is_production():
        return
    from agentwall.audit.schema import has_persistent_hmac_key, is_dev_mode

    if not is_dev_mode() and not has_persistent_hmac_key():
        raise RuntimeError(
            "Refusing to start without a persistent AGENTWALL_HMAC_KEY (audit chain would not "
            "be verifiable after restart). Run 'python -m agentwall init' to generate persistent "
            "keys, or explicitly start in development mode with '--dev' / AGENTWALL_DEV_MODE=1."
        )


# -- JWT -----------------------------------------------------------------------

def create_jwt(payload: dict) -> str:
    """Standard JWT creation using PyJWT."""
    iat = int(time.time())
    exp = iat + JWT_TTL
    full_payload = {**payload, "iat": iat, "exp": exp}
    return jwt.encode(full_payload, JWT_SECRET, algorithm="HS256")


def verify_jwt(token: str) -> dict | None:
    """Standard JWT verification using PyJWT."""
    try:
        return jwt.decode(
            token, JWT_SECRET, algorithms=["HS256"], options={"require": ["exp", "iat", "sub"]}
        )
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


# -- FastAPI dependency --------------------------------------------------------

def _allowed_origin_hosts(request_host: str | None) -> set[str]:
    hosts: set[str] = set()
    if request_host:
        hosts.add(request_host.strip().lower())
    for origin in os.getenv("AGENTWALL_CORS_ORIGINS", "").split(","):
        origin = origin.strip()
        if not origin:
            continue
        parsed = urllib.parse.urlparse(origin)
        if parsed.netloc:
            hosts.add(parsed.netloc.lower())
    return hosts


def _extract_origin_host(header_value: str) -> str | None:
    parsed = urllib.parse.urlparse(header_value.strip())
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return parsed.netloc.lower()
    return None


def verify_cookie_csrf(request: Request) -> None:
    """Enforce same-origin / custom-header CSRF checks for cookie-authenticated mutations."""
    if request.method.upper() in ("GET", "HEAD", "OPTIONS"):
        return
    expected_hosts = _allowed_origin_hosts(request.headers.get("host") or request.url.netloc)
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")
    requested_with = request.headers.get("x-requested-with", "").strip().lower()

    if origin:
        origin_host = _extract_origin_host(origin)
        if not origin_host or origin_host not in expected_hosts:
            raise HTTPException(status_code=403, detail="CSRF check failed: cross-origin request blocked")
        return

    if referer:
        referer_host = _extract_origin_host(referer)
        if not referer_host or referer_host not in expected_hosts:
            raise HTTPException(status_code=403, detail="CSRF check failed: cross-origin referer blocked")
        return

    if requested_with == "agentwall":
        return

    raise HTTPException(
        status_code=403,
        detail="CSRF check failed: missing same-origin header or X-Requested-With: AgentWall",
    )


def verify_websocket_cookie(websocket: WebSocket) -> dict | None:
    """Verify HttpOnly session cookie on WebSocket upgrade, enforcing Origin for CSWSH protection."""
    cookie_token = websocket.cookies.get(SESSION_COOKIE_NAME)
    if not cookie_token:
        return None
    origin = websocket.headers.get("origin")
    if origin:
        expected_hosts = _allowed_origin_hosts(websocket.headers.get("host") or websocket.url.netloc)
        origin_host = _extract_origin_host(origin)
        if not origin_host or origin_host not in expected_hosts:
            raise HTTPException(status_code=403, detail="Cross-origin WebSocket rejected")
    return verify_jwt(cookie_token)


def require_auth_token(token: str) -> dict:
    """Non-async helper for WebSocket/parameter-based auth."""
    if not AUTH_ENABLED:
        return {"sub": "anonymous", "auth": "disabled"}
    payload = verify_jwt(token)
    if payload:
        return payload
    if valid_api_key(token):
        return _key_principal(token)
    raise HTTPException(status_code=401, detail="Invalid or expired token")


async def require_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = _BEARER_DEP,
):
    """FastAPI dependency - attach to any route that needs auth."""
    if not AUTH_ENABLED:
        return {"sub": "anonymous", "auth": "disabled"}

    # Method 1: API key in header
    api_key = request.headers.get("X-AgentWall-Key")
    if api_key:
        if valid_api_key(api_key):
            return _key_principal(api_key)
        raise HTTPException(status_code=401, detail="Invalid API key")

    # Method 2: Bearer JWT (API / CLI / Prometheus)
    if credentials and credentials.scheme.lower() == "bearer":
        payload = verify_jwt(credentials.credentials)
        if payload:
            return payload
        if valid_api_key(credentials.credentials):  # e.g. Prometheus bearer credentials
            return _key_principal(credentials.credentials)
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    # Method 3: HttpOnly session cookie (dashboard UI)
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_token:
        payload = verify_jwt(cookie_token)
        if payload:
            verify_cookie_csrf(request)
            return payload
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    raise HTTPException(
        status_code=401,
        detail="Authentication required. Use X-AgentWall-Key header, Bearer token, or session cookie.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def optional_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = _BEARER_DEP,
):
    """Like require_auth but returns None instead of raising."""
    if not AUTH_ENABLED:
        return {"sub": "anonymous", "auth": "disabled"}
    try:
        return await require_auth(request, credentials)
    except HTTPException:
        return None
