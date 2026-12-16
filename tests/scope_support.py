"""Test stand-in for the operator who declares a task's scope.

Most tests are not about scopes, but every write now needs one. `ensure_scope` gives a task a
broad scope the first time the pipeline is used with it: every write operation, on every seeded
record of its target kind plus the proposal's own target, up to 100 times, with no limits. It
goes through the unrestricted test connection, the way a test sets up any other state.

Tests that are about scopes (or that need a task to have none) opt out with the `real_scope`
marker and declare what they need through `declare_scope`.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from anglers_guardrail.db.migrate import migration_conn
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.domains.ecommerce.seed import Fixture
from anglers_guardrail.schemas.scope import canonical_json, parse_scope, scope_sha256

_ID = re.compile(r"^[A-Z]{3}-[0-9]{1,20}$")
_SEEDED = sorted(
    {v for k, v in vars(Fixture).items() if isinstance(v, str) and _ID.match(v)}
    | {f"ORD-{n}" for n in range(1001, 1011)}
    | {f"CUS-{n}" for n in range(4471, 4480)})


def broad_scope(raw_proposal: str | bytes | None = None, *, max_count: int = 100) -> str:
    """Canonical JSON of the broad test scope, including the proposal's own target."""
    own: tuple[str, str] | None = None
    try:
        data = json.loads(raw_proposal) if raw_proposal is not None else None
        if isinstance(data, dict) and isinstance(data.get("op"), str) \
                and isinstance(data.get("target_id"), str) and _ID.match(data["target_id"]):
            own = (data["op"], data["target_id"])
    except (ValueError, TypeError):
        own = None
    writes = []
    for op in sorted(default_domain().executors):
        prefix = default_domain().operations[op].target_prefix
        targets = {t for t in _SEEDED if t.startswith(f"{prefix}-")}
        if own is not None and own[0] == op and own[1].startswith(f"{prefix}-"):
            targets.add(own[1])
        if targets:  # an operation whose targets are made at run time (refunds, history rows)
            writes.append({"op": op, "targets": sorted(targets)[:100], "max_count": max_count})
    return canonical_json(parse_scope({"writes": writes}))


def ensure_scope(db_path: str | Path, task_id: str, raw_proposal: str | bytes | None = None,
                 scope_text: str | None = None) -> None:
    """Declare the broad scope for `task_id` unless it already has one. Never raises: a test whose
    database is locked or missing then fails on the scope, which is what it should show."""
    try:
        conn = migration_conn(db_path)
    except (sqlite3.Error, OSError):
        return
    try:
        if conn.execute("SELECT 1 FROM task_scopes WHERE id = ?", (task_id,)).fetchone():
            return
        text = scope_text or broad_scope(raw_proposal)
        conn.execute(
            "INSERT OR IGNORE INTO task_scopes (id, scope_json, scope_sha256, opened_by, "
            "opened_at) VALUES (?, ?, ?, 'test', '2026-06-01T12:00:00Z')",
            (task_id, text, scope_sha256(parse_scope(text))))
    except (sqlite3.Error, ValueError):
        return
    finally:
        conn.close()


def read_only_scope() -> str:
    """Canonical JSON of a scope that allows no write (the product's own helper, as text)."""
    from anglers_guardrail.schemas.scope import canonical_json
    from anglers_guardrail.schemas.scope import read_only_scope as helper

    return canonical_json(helper())
