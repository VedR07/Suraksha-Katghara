"""Declaring and reading a task's scope (trusted code only).

`declare_scope` is the one writer of task_scopes. It runs in the trusted process, on the
insert-only scope_writer connection. A scope never changes: declaring the same task id again with
the identical scope returns the stored one, with a different scope it is refused, so widening a
scope means a new task id. The agent process has no path here: no message, tool or session
argument it controls carries a scope.
"""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from anglers_guardrail.clock import Clock, to_ts
from anglers_guardrail.db.connections import resolver_read_conn, scope_writer_conn
from anglers_guardrail.schemas.scope import (
    ScopeInvalid,
    TaskScope,
    canonical_json,
    parse_scope,
    scope_sha256,
)

TASK_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


class ScopeConflict(ValueError):
    """The task already has a different scope. A scope is never changed or widened."""


@dataclass(frozen=True)
class DeclaredScope:
    task_id: str
    scope: TaskScope
    sha256: str
    opened_by: str
    opened_at: str
    created: bool  # True when this call wrote it, False when it was already declared


def _check_task_id(task_id: str) -> None:
    if not isinstance(task_id, str) or not TASK_ID_RE.fullmatch(task_id):
        raise ScopeInvalid(f"task_id must match {TASK_ID_RE.pattern}")


def read_scope(db_path: str | Path, task_id: str) -> DeclaredScope | None:
    """The stored scope of a task, or None. Re-parses it and re-checks its hash, so a row that
    was changed outside the code paths here is refused instead of trusted."""
    _check_task_id(task_id)
    conn = resolver_read_conn(db_path)
    try:
        row = conn.execute(
            "SELECT scope_json, scope_sha256, opened_by, opened_at FROM task_scopes WHERE id = ?",
            (task_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    scope = parse_scope(row[0])
    if canonical_json(scope) != row[0] or scope_sha256(scope) != row[1]:
        raise ScopeInvalid(f"stored scope of task {task_id!r} does not match its hash")
    return DeclaredScope(task_id, scope, row[1], row[2], row[3], created=False)


def declare_scope(db_path: str | Path, task_id: str, scope: TaskScope | str | bytes | dict, *,
                  opened_by: str, clock: Clock) -> DeclaredScope:
    """Store `scope` for `task_id`. Idempotent for the identical scope; ScopeConflict otherwise."""
    _check_task_id(task_id)
    if not isinstance(opened_by, str) or not 1 <= len(opened_by) <= 64:
        raise ScopeInvalid("opened_by must be 1 to 64 characters")
    parsed = scope if isinstance(scope, TaskScope) else parse_scope(scope)
    text, digest, at = canonical_json(parsed), scope_sha256(parsed), to_ts(clock.now())
    conn = scope_writer_conn(db_path)
    try:
        conn.execute(
            "INSERT INTO task_scopes (id, scope_json, scope_sha256, opened_by, opened_at) "
            "VALUES (?, ?, ?, ?, ?)", (task_id, text, digest, opened_by, at))
    except sqlite3.IntegrityError:
        existing = read_scope(db_path, task_id)
        if existing is None:  # a CHECK failed, not a repeat of the task id
            raise
        if existing.sha256 != digest:
            raise ScopeConflict(
                f"task {task_id!r} already has a different scope; "
                "a scope is never changed, open a new task for a wider one") from None
        return existing
    finally:
        conn.close()
    return DeclaredScope(task_id, parsed, digest, opened_by, at, created=True)
