"""
PostgreSQL implementation of the audit write queue (selected when DATABASE_URL is postgres).

Same interface and the same full-row HMAC chain as the DuckDB queue (agentwall/audit/chain.py).
Each write takes a transaction-scoped advisory lock and reads the chain head inside that
transaction, so several workers or replicas append to one consistent chain.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from dataclasses import dataclass

import psycopg2  # vibeaudit: ignore[QA007] optional integration, not needed by the core proxy

from agentwall.audit import chain
from agentwall.audit.schema import get_hmac_key

logger = logging.getLogger("agentwall.audit.postgres_queue")

_CHAIN_LOCK = 0x41574C  # advisory lock id for the audit chain


@dataclass
class WriteRequest:
    row: tuple
    future: asyncio.Future


class PostgresWriteQueue:
    _instance = None

    @classmethod
    def get(cls) -> PostgresWriteQueue:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        self._queue: asyncio.Queue = asyncio.Queue(maxsize=10_000)
        self._task: asyncio.Task | None = None
        self.db_url = os.getenv("DATABASE_URL")
        self._con = None  # schema._conn() opens its own Postgres connections
        self._broadcast_cb = None

    def start(self, loop: asyncio.AbstractEventLoop | None = None, broadcast_cb=None):
        self._broadcast_cb = broadcast_cb
        if os.getenv("AGENTWALL_AUDIT_ANCHOR"):
            from agentwall.audit.schema import PGConnection
            con = PGConnection(self.db_url)
            try:
                chain.catch_up_anchor(con)  # events committed but never exported (crash window)
            finally:
                con.close()
        self._task = asyncio.ensure_future(self._drain())

    def stop(self):
        if self._task:
            self._task.cancel()

    async def flush(self):
        await self._queue.join()

    def queue_size(self) -> int:
        return self._queue.qsize()

    async def write(self, row: tuple) -> str:
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        await self._queue.put(WriteRequest(row=row, future=future))
        return await future

    async def _drain(self):
        while True:
            req = await self._queue.get()
            try:
                loop = asyncio.get_running_loop()
                event_id = await loop.run_in_executor(None, self._sync_write, req.row)
                if not req.future.done():
                    req.future.set_result(event_id)
            except Exception as exc:  # drain worker must never die and deadlock waiters
                logger.exception("Postgres audit write failed")
                if not req.future.done():
                    req.future.set_exception(exc)
            finally:
                self._queue.task_done()

    def _sync_write(self, row: tuple) -> str:
        (
            session_id, agent_id, call_id, tool_name, arguments, verdict, reason, details,
            mitre_id, source_fmt, latency_ms, shadow_block, key_id,
        ) = row
        conn = psycopg2.connect(self.db_url)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", (_CHAIN_LOCK,))
                cur.execute(
                    "SELECT seq, chain_hash FROM audit_events "
                    "ORDER BY seq DESC NULLS LAST, ts DESC LIMIT 1"
                )
                head_row = cur.fetchone()
                rec = chain.make_record(
                    get_hmac_key(),
                    (int(head_row[0] or 0), head_row[1]) if head_row else (0, chain.GENESIS),
                    event_id=str(uuid.uuid4()), session_id=session_id,
                    agent_id=agent_id, call_id=call_id, tool_name=tool_name,
                    arguments=json.dumps(arguments, default=str), verdict=verdict, reason=reason,
                    details=json.dumps(details, default=str), mitre_id=mitre_id, source_fmt=source_fmt,
                    latency_ms=latency_ms, shadow_block=shadow_block, key_id=key_id, ts=time.time(),
                )
                cur.execute(chain.insert_sql("%s"), [rec[c] for c in chain.COLUMNS])  # vibeaudit: ignore[BE001] only the driver placeholder is interpolated; values are bound
            conn.commit()
            chain.anchor(rec)
            return rec["event_id"]
        finally:
            conn.close()
