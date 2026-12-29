"""Session ownership binding across in-memory/DuckDB, PostgreSQL, and Redis.

Every session (`X-AgentWall-Session` or auto-generated UUID4) is bound to the
authenticated principal that first created or used it. If a different principal
attempts to reuse or read that session ID, the request is rejected with HTTP 403.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

import duckdb
from fastapi import HTTPException

_redis_mod: Any = None
try:
    import redis as _redis_pkg

    _redis_mod = _redis_pkg
except ImportError:
    pass

_DB_ERRORS: tuple[type[BaseException], ...] = (OSError, RuntimeError, ValueError, duckdb.Error)
try:
    import psycopg2 as _psycopg2_mod

    _DB_ERRORS = (*_DB_ERRORS, _psycopg2_mod.Error)
except ImportError:
    pass


def principal_id(auth: dict[str, Any] | None) -> str:
    """Stable identifier for the authenticated principal owning a session."""
    if not auth or auth.get("auth") == "disabled" or auth.get("sub") == "anonymous":
        return "anonymous"
    agent = auth.get("agent")
    if agent:
        return f"agent:{agent}"
    sub = auth.get("sub")
    if sub == "api_key":
        key_id = auth.get("key_id") or auth.get("key_prefix") or "unknown"
        return f"key:{key_id}"
    return f"jwt:{sub or 'unknown'}"


def is_admin(auth: dict[str, Any] | None) -> bool:
    if not auth:
        return False
    return auth.get("sub") == "admin" and auth.get("role", "admin") == "admin"


class SessionOwnerStore:
    """Stores `session_id -> principal_id` bindings across Redis, Postgres, DuckDB, and memory."""

    _instance: SessionOwnerStore | None = None
    _REDIS_PREFIX = "agentwall:session_owner:"

    @classmethod
    def instance(cls) -> SessionOwnerStore:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset(cls) -> None:
        cls._instance = None

    def __init__(self, ttl: int | None = None):
        self.ttl = ttl if ttl is not None else int(os.getenv("AGENTWALL_SESSION_OWNER_TTL", "86400"))
        self._lock = threading.Lock()
        self._local: dict[str, str] = {}
        self._r = None
        redis_url = os.getenv("REDIS_URL")
        if _redis_mod and redis_url:
            try:
                client = _redis_mod.from_url(redis_url, decode_responses=True)
                client.ping()
                self._r = client
            except (OSError, RuntimeError, ValueError):
                self._r = None

    def claim_or_verify(self, session_id: str, auth: dict[str, Any] | None) -> str:
        """Bind `session_id` to `auth`'s principal on first use, or reject with 403 on mismatch."""
        owner = principal_id(auth)
        if owner == "anonymous":
            return owner
        if not session_id:
            raise HTTPException(status_code=400, detail="Missing session_id")

        existing = self._claim_or_get(session_id, owner)
        if existing != owner:
            raise HTTPException(
                status_code=403,
                detail=f"Session '{session_id}' belongs to another principal",
            )
        return owner

    def verify_read_access(self, session_id: str, auth: dict[str, Any] | None) -> None:
        """Ensure non-admin principals can only inspect sessions they own."""
        owner = principal_id(auth)
        if owner == "anonymous" or is_admin(auth):
            return
        existing = self.get_owner(session_id)
        if existing is not None and existing != owner:
            raise HTTPException(
                status_code=403,
                detail=f"Session '{session_id}' belongs to another principal",
            )

    def get_owner(self, session_id: str) -> str | None:
        if self._r is not None:
            try:
                val = self._r.get(self._REDIS_PREFIX + session_id)
                if val is not None:
                    return str(val)
            except (OSError, RuntimeError, ValueError):
                self._r = None

        with self._lock:
            if session_id in self._local:
                return self._local[session_id]

        db_owner = self._db_get_owner(session_id)
        if db_owner is not None:
            with self._lock:
                self._local[session_id] = db_owner
        return db_owner

    def _claim_or_get(self, session_id: str, owner: str) -> str:
        # 1. Redis atomic SETNX if Redis is configured.
        if self._r is not None:
            try:
                key = self._REDIS_PREFIX + session_id
                claimed = self._r.set(key, owner, nx=True, ex=self.ttl)
                if claimed:
                    with self._lock:
                        self._local[session_id] = owner
                    self._db_persist_owner(session_id, owner)
                    return owner
                existing = self._r.get(key)
                if existing is not None:
                    existing_str = str(existing)
                    with self._lock:
                        self._local[session_id] = existing_str
                    return existing_str
            except (OSError, RuntimeError, ValueError):
                self._r = None

        # 2. Database + in-process lock (handles both PostgreSQL multi-replica and DuckDB/memory).
        with self._lock:
            if session_id in self._local:
                return self._local[session_id]
            existing = self._db_claim_or_get(session_id, owner)
            self._local[session_id] = existing
            return existing

    def _db_get_owner(self, session_id: str) -> str | None:
        from agentwall.audit.schema import _close_conn, _conn

        con = None
        try:
            con = _conn()
            row = con.execute(
                "SELECT owner FROM session_owners WHERE session_id = ?",
                [session_id],
            ).fetchone()
            return str(row[0]) if row else None
        except _DB_ERRORS:
            return None
        finally:
            if con is not None:
                _close_conn(con)

    def _db_persist_owner(self, session_id: str, owner: str) -> None:
        from agentwall.audit.schema import _close_conn, _conn

        con = None
        try:
            con = _conn()
            con.execute(
                "INSERT INTO session_owners (session_id, owner, created_at) "
                "VALUES (?, ?, ?) ON CONFLICT (session_id) DO NOTHING",
                [session_id, owner, time.time()],
            )
        except _DB_ERRORS:
            return
        finally:
            if con is not None:
                _close_conn(con)

    def _db_claim_or_get(self, session_id: str, owner: str) -> str:
        from agentwall.audit.schema import _close_conn, _conn

        con = None
        try:
            con = _conn()
            con.execute(
                "INSERT INTO session_owners (session_id, owner, created_at) "
                "VALUES (?, ?, ?) ON CONFLICT (session_id) DO NOTHING",
                [session_id, owner, time.time()],
            )
            row = con.execute(
                "SELECT owner FROM session_owners WHERE session_id = ?",
                [session_id],
            ).fetchone()
            return str(row[0]) if row else owner
        except _DB_ERRORS:
            # In-memory fallback if DB table is not initialized yet (e.g., isolated unit test).
            return owner
        finally:
            if con is not None:
                _close_conn(con)
