"""Tier 0 reads: fixed, parameterized queries on `tier0_read_conn`, run only after the router
allowed the read. The readers themselves belong to the domain packs (domains/<pack>/reads.py).

A reader gets the target id the contract verified (from the evidence row, never from the
proposal) and can select only the columns listed for `tier0_read` in the access policy: the
authorizer refuses anything else. Text a third party wrote goes into `ReadResult.untrusted`,
never into `ReadResult.result`.

The queries run in their own read transaction just after verification, not in the verification
snapshot (docs/security-model.md).
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from pathlib import Path

from anglers_guardrail.db.connections import DatabaseNotReady, tier0_read_conn
from anglers_guardrail.schemas.result import ReadResult

Reader = Callable[[sqlite3.Connection, str], ReadResult]


class ReadError(RuntimeError):
    def __init__(self, message: str, *, busy: bool = False) -> None:
        super().__init__(message)
        self.busy = busy


MAX_ROWS = 50


def rows(conn: sqlite3.Connection, sql: str, key: str,
         limit: int = MAX_ROWS) -> tuple[list[dict[str, object]], bool]:
    """Up to `limit` rows as dicts, and whether there were more."""
    cur = conn.execute(sql, (key,))
    names = [d[0] for d in cur.description]
    found = [dict(zip(names, r, strict=True)) for r in cur.fetchmany(limit + 1)]
    return found[:limit], len(found) > limit


def ids(found: list[dict[str, object]]) -> list[str]:
    return [str(r["id"]) for r in found]


def run_read(db_path: str | Path, reader: Reader, target_id: str, *,
             busy_timeout_s: float) -> ReadResult:
    """Run one reader in one read snapshot. Raises ReadError on any database error."""
    try:
        conn = tier0_read_conn(db_path, busy_timeout_s=busy_timeout_s)
        try:
            conn.execute("BEGIN")
            return reader(conn, target_id)
        finally:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            finally:
                conn.close()
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        busy = getattr(exc, "sqlite_errorcode", None) in (sqlite3.SQLITE_BUSY,
                                                          sqlite3.SQLITE_LOCKED)
        raise ReadError(f"read failed: {exc}", busy=busy) from exc
