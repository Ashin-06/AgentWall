"""
PostgreSQL implementation of the audit write queue (selected when DATABASE_URL is postgres).

Same interface and the same full-row HMAC chain as the DuckDB queue (agentwall/audit/chain.py).
Each write takes a transaction-scoped advisory lock and reads the chain head inside that
transaction, so several workers or replicas append to one consistent chain.
"""
import asyncio
import json
import os
import time
import uuid
from dataclasses import dataclass

import psycopg2  # vibeaudit: ignore[QA007] optional integration, not needed by the core proxy

from agentwall.audit import chain
from agentwall.audit.schema import HMAC_KEY

_CHAIN_LOCK = 0x41574C  # advisory lock id for the audit chain


@dataclass
class WriteRequest:
    row:    tuple
    future: asyncio.Future


class _Cur:
    """Lets chain.head() run on a psycopg2 cursor (execute returns the cursor)."""
    def __init__(self, cur):
        self._cur = cur

    def execute(self, sql, args=None):
        self._cur.execute(sql, args)
        return self._cur


class PostgresWriteQueue:
    _instance = None

    @classmethod
    def get(cls) -> "PostgresWriteQueue":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def __init__(self):
        self._queue: asyncio.Queue = asyncio.Queue(maxsize=10_000)
        self._task: asyncio.Task | None = None
        self.db_url = os.getenv("DATABASE_URL")
        self._con = None  # schema._conn() opens its own Postgres connections
        self._broadcast_cb = None

    def start(self, loop: asyncio.AbstractEventLoop = None, broadcast_cb=None):
        self._broadcast_cb = broadcast_cb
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
                req.future.set_result(event_id)
            except Exception as e:
                print(f"[PostgresWriteQueue] [ERROR] audit write failed: {e}")
                req.future.set_exception(e)
            finally:
                self._queue.task_done()

    def _sync_write(self, row: tuple) -> str:
        (session_id, agent_id, call_id, tool_name, arguments, verdict, reason, details,
         mitre_id, source_fmt, latency_ms, shadow_block, key_id) = row
        conn = psycopg2.connect(self.db_url)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", (_CHAIN_LOCK,))
                rec = chain.make_record(
                    HMAC_KEY, chain.head(_Cur(cur)), event_id=str(uuid.uuid4()), session_id=session_id,
                    agent_id=agent_id, call_id=call_id, tool_name=tool_name,
                    arguments=json.dumps(arguments, default=str), verdict=verdict, reason=reason,
                    details=json.dumps(details, default=str), mitre_id=mitre_id, source_fmt=source_fmt,
                    latency_ms=latency_ms, shadow_block=shadow_block, key_id=key_id, ts=time.time())
                cur.execute(chain.insert_sql("%s"), [rec[c] for c in chain.COLUMNS])  # vibeaudit: ignore[BE001] only the driver placeholder is interpolated; values are bound
            conn.commit()
            return rec["event_id"]
        finally:
            conn.close()
