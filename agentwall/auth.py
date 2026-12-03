"""
Authentication middleware for AgentWall.

Two modes:
  1. API Key   - static secret in header X-AgentWall-Key (for agents/services)
  2. JWT Token - short-lived token for dashboard UI

Generate a key:
  python -c "import secrets; print(secrets.token_urlsafe(32))"
"""
import os
import re
import time
import jwt
import secrets
from typing import Optional

from fastapi import Request, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

# -- Config --------------------------------------------------------------------
# Comma-separated API keys. "agent_id=key" binds a key to one agent identity: requests with that
# key always act as that agent, and no other credential may claim it. A plain "key" is unbound
# (accepted outside production only).
_AGENT_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def parse_keys(raw: str) -> dict:
    """{key: bound agent id or None}."""
    out = {}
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
JWT_SECRET = os.getenv("AGENTWALL_JWT_SECRET")
if not JWT_SECRET:
    JWT_SECRET = secrets.token_urlsafe(48)
    print("[Security] Using an ephemeral JWT secret; sessions expire on restart.")

JWT_TTL    = int(os.getenv("AGENTWALL_JWT_TTL", "3600"))  # seconds

# If no keys configured, auth is DISABLED unless explicitly forced
# PRODUCTION DEFAULT: Auth is enabled
AUTH_ENABLED = os.getenv("AGENTWALL_AUTH_ENABLED", "1") == "1"

_bearer = HTTPBearer(auto_error=False)


def valid_api_key(key: str) -> bool:
    """Constant-time comparison against every configured key."""
    import hmac
    return bool(key) and any(hmac.compare_digest(key.encode(), k.encode()) for k in API_KEYS)


def _key_principal(key: str) -> dict:
    import hmac
    agent = next((a for k, a in KEY_AGENTS.items() if hmac.compare_digest(key.encode(), k.encode())), None)
    return {"sub": "api_key", "key_prefix": key[:8], "agent": agent}


def resolve_agent(auth: dict, claimed: Optional[str], default: str = "unknown_agent") -> str:
    """The agent identity a request may act as. A bound API key decides it; a header or body
    field can only repeat it. Identities bound to a key cannot be claimed by anyone else."""
    bound = (auth or {}).get("agent")
    if bound:
        if claimed and claimed != bound:
            raise HTTPException(status_code=403, detail=f"This API key is bound to agent '{bound}'")
        return bound
    if claimed and claimed in BOUND_AGENTS:
        raise HTTPException(status_code=403, detail=f"Agent '{claimed}' can only be used with its own API key")
    return claimed or default


def validate_production_config():
    """Fail startup before serving traffic with known development credentials."""
    if os.getenv("AGENTWALL_ENV") != "production":
        return
    placeholders = {
        "admin", "admin-password-change-me", "change-this-in-production-1234567890",
        "agentwall-dev-stable-secret-2024", "agentwall_dev_key", "key-1", "key-2", "key-3",
        "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abc",
    }
    for name, minimum in (("AGENTWALL_JWT_SECRET", 32), ("AGENTWALL_HMAC_KEY", 32),
                          ("AGENTWALL_ADMIN_PASSWORD", 16)):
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


# -- JWT (minimal, no external deps) ------------------------------------------

def create_jwt(payload: dict) -> str:
    """Standard JWT creation using PyJWT."""
    iat = int(time.time())
    exp = iat + JWT_TTL
    full_payload = {**payload, "iat": iat, "exp": exp}
    return jwt.encode(full_payload, JWT_SECRET, algorithm="HS256")

def verify_jwt(token: str) -> Optional[dict]:
    """Standard JWT verification using PyJWT."""
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"],
                          options={"require": ["exp", "iat", "sub"]})
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


# -- FastAPI dependency --------------------------------------------------------

def require_auth_token(token: str) -> dict:
    """Non-async helper for WebSocket/parameter-based auth."""
    if not AUTH_ENABLED:
        return {"sub": "anonymous"}
    payload = verify_jwt(token)
    if payload:
        return payload
    # Check if it's a valid API key (fallback for some integrations)
    if valid_api_key(token):
        return _key_principal(token)
    raise HTTPException(status_code=401, detail="Invalid or expired token")


async def require_auth(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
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

    # Method 2: Bearer JWT (dashboard)
    if credentials and credentials.scheme.lower() == "bearer":
        payload = verify_jwt(credentials.credentials)
        if payload:
            return payload
        if valid_api_key(credentials.credentials):  # e.g. Prometheus bearer credentials
            return _key_principal(credentials.credentials)
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    raise HTTPException(
        status_code=401,
        detail="Authentication required. Use X-AgentWall-Key header or Bearer token.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def optional_auth(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
):
    """Like require_auth but returns None instead of raising."""
    if not AUTH_ENABLED:
        return {"sub": "anonymous"}
    try:
        return await require_auth(request, credentials)
    except HTTPException:
        return None
