"""task_scopes: written once by the scope_writer role, never changed, readable as evidence."""

from __future__ import annotations

import sqlite3

import pytest

from anglers_guardrail.db.connections import (
    Role,
    audit_writer_conn,
    controller_conn,
    integrity_read_conn,
    load_access_policy,
    open_connection,
    resolver_read_conn,
    scope_writer_conn,
    tier0_read_conn,
)
from anglers_guardrail.schemas.scope import ScopeInvalid, canonical_json, parse_scope
from anglers_guardrail.task_scope import ScopeConflict, declare_scope, read_scope
from helpers import aborts, denied

POLICY = load_access_policy()
REFUND = {"op": "issue_refund", "targets": ["ORD-1001"],
          "limits": {"amount_minor": {"max": 500000}}}
INSERT = ("INSERT INTO task_scopes (id, scope_json, scope_sha256, opened_by, opened_at) "
          "VALUES ('t1', '{}', ?, 'op', '2026-06-01T12:00:00Z')")
HASH = "a" * 64


def test_task_scopes_is_evidence_not_audit() -> None:
    assert "task_scopes" in POLICY.tables.evidence
    assert "task_scopes" not in POLICY.tables.audit
    for role in (Role.RESOLVER_READ, Role.INTEGRITY_READ, Role.CONTROLLER):
        assert "task_scopes" in POLICY.roles[role].read
    assert "task_scopes" not in POLICY.roles[Role.TIER0_READ].read


def test_only_the_scope_writer_can_insert_scopes() -> None:
    for role, rp in POLICY.roles.items():
        assert ("task_scopes" in rp.insert) == (role is Role.SCOPE_WRITER), role
        assert "task_scopes" not in rp.update, role


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.SCOPE_WRITER],
                         ids=lambda r: r.value)
def test_no_other_role_can_write_a_scope(db, role) -> None:
    conn = open_connection(role, db)
    try:
        denied(conn, INSERT, (HASH,))
    finally:
        conn.close()


def test_the_scope_writer_is_insert_only(db) -> None:
    conn = scope_writer_conn(db)
    try:
        for sql in ("SELECT * FROM task_scopes", "SELECT id FROM task_scopes",
                    "UPDATE task_scopes SET opened_by = 'x'", "DELETE FROM task_scopes",
                    "INSERT INTO orders (id) VALUES ('ORD-9')",
                    "INSERT INTO decisions (decision_id) VALUES ('x')",
                    "SELECT * FROM actors"):
            denied(conn, sql)
    finally:
        conn.close()


def test_scopes_cannot_be_updated_or_deleted_even_by_the_database_owner(raw) -> None:
    raw.execute(INSERT, (HASH,))
    aborts(raw, "UPDATE task_scopes SET scope_json = '{\"writes\": []}'", match="append-only")
    aborts(raw, "DELETE FROM task_scopes", match="append-only")


@pytest.mark.parametrize("column, value", [
    ("id", "has space"), ("id", ""), ("id", "x" * 65),
    ("version", 2), ("scope_json", "not json"),
    ("scope_sha256", "short"), ("scope_sha256", "G" * 64),
    ("opened_by", ""), ("opened_at", "yesterday"),
])
def test_the_table_refuses_malformed_rows(raw, column, value) -> None:
    row = {"id": "t1", "version": 1, "scope_json": "{}", "scope_sha256": HASH,
           "opened_by": "op", "opened_at": "2026-06-01T12:00:00Z", column: value}
    with pytest.raises(sqlite3.IntegrityError):
        raw.execute("INSERT INTO task_scopes (id, version, scope_json, scope_sha256, opened_by, "
                    "opened_at) VALUES (:id, :version, :scope_json, :scope_sha256, :opened_by, "
                    ":opened_at)", row)


def test_resolver_and_controller_can_read_scopes(db, clock) -> None:
    declare_scope(db, "t1", {"writes": [REFUND]}, opened_by="op", clock=clock)
    for make in (resolver_read_conn, integrity_read_conn, controller_conn):
        conn = make(db)
        try:
            assert conn.execute("SELECT count(*) FROM task_scopes").fetchone()[0] == 1
        finally:
            conn.close()
    for make in (tier0_read_conn, audit_writer_conn):
        conn = make(db)
        try:
            denied(conn, "SELECT * FROM task_scopes")
        finally:
            conn.close()


# ── declare_scope ───────────────────────────────────────────────────────────

def test_declare_stores_the_canonical_scope(db, clock) -> None:
    declared = declare_scope(db, "t1", {"writes": [REFUND]}, opened_by="operator", clock=clock)
    assert declared.created and declared.opened_by == "operator"
    stored = read_scope(db, "t1")
    assert stored is not None and not stored.created
    assert stored.scope == declared.scope and stored.sha256 == declared.sha256
    assert canonical_json(stored.scope) == canonical_json(parse_scope({"writes": [REFUND]}))


def test_declaring_the_identical_scope_again_returns_the_stored_one(db, clock) -> None:
    first = declare_scope(db, "t1", {"writes": [REFUND]}, opened_by="a", clock=clock)
    clock.advance(60)
    again = declare_scope(db, "t1", {"writes": [REFUND]}, opened_by="b", clock=clock)
    assert not again.created
    assert (again.sha256, again.opened_by, again.opened_at) == (
        first.sha256, "a", first.opened_at)  # the original, not the repeat


def test_a_different_scope_for_the_same_task_is_refused(db, clock) -> None:
    declare_scope(db, "t1", {"writes": [REFUND]}, opened_by="op", clock=clock)
    wider = {"writes": [{**REFUND, "limits": {"amount_minor": {"max": 900000}}}]}
    with pytest.raises(ScopeConflict):
        declare_scope(db, "t1", wider, opened_by="op", clock=clock)
    with pytest.raises(ScopeConflict):
        declare_scope(db, "t1", {}, opened_by="op", clock=clock)
    assert read_scope(db, "t1").scope == parse_scope({"writes": [REFUND]})  # unchanged
    declare_scope(db, "t2", wider, opened_by="op", clock=clock)  # a wider scope is a new task


def test_the_same_scope_in_another_order_is_the_same_scope(db, clock) -> None:
    a = {"writes": [{**REFUND, "targets": ["ORD-1001", "ORD-1002"]}]}
    b = {"writes": [{**REFUND, "targets": ["ORD-1002", "ORD-1001"]}]}
    declare_scope(db, "t1", a, opened_by="op", clock=clock)
    assert not declare_scope(db, "t1", b, opened_by="op", clock=clock).created


@pytest.mark.parametrize("task_id", ["", " ", "a b", "x" * 65, "t;1", "t\n", "é"])
def test_a_bad_task_id_is_refused(db, clock, task_id) -> None:
    with pytest.raises(ScopeInvalid):
        declare_scope(db, task_id, {}, opened_by="op", clock=clock)
    with pytest.raises(ScopeInvalid):
        read_scope(db, task_id)


def test_an_invalid_scope_is_refused_and_nothing_is_stored(db, clock) -> None:
    with pytest.raises(ScopeInvalid):
        declare_scope(db, "t1", {"writes": [{"op": "issue_refund"}]}, opened_by="op", clock=clock)
    assert read_scope(db, "t1") is None


def test_an_unknown_task_has_no_scope(db) -> None:
    assert read_scope(db, "nope") is None


def test_a_row_that_does_not_match_its_hash_is_refused(raw, db) -> None:
    raw.execute("INSERT INTO task_scopes (id, scope_json, scope_sha256, opened_by, opened_at) "
                "VALUES ('t1', ?, ?, 'op', '2026-06-01T12:00:00Z')",
                (canonical_json(parse_scope({"writes": [REFUND]})), HASH))
    with pytest.raises(ScopeInvalid, match="hash"):
        read_scope(db, "t1")


def test_a_row_that_is_not_canonical_is_refused(raw, db) -> None:
    raw.execute("INSERT INTO task_scopes (id, scope_json, scope_sha256, opened_by, opened_at) "
                "VALUES ('t1', ?, ?, 'op', '2026-06-01T12:00:00Z')",
                ('{"writes": [], "version": 1}', HASH))
    with pytest.raises(ScopeInvalid):
        read_scope(db, "t1")
