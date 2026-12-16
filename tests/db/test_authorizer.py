"""Connection factories and their default-deny authorizers, role by role."""

from __future__ import annotations

import sqlite3

import pytest

from anglers_guardrail.db.connections import (
    DatabaseNotReady,
    Role,
    RolePolicy,
    audit_chain_read_conn,
    audit_read_conn,
    audit_writer_conn,
    build_authorizer,
    controller_conn,
    integrity_read_conn,
    load_access_policy,
    open_connection,
    resolver_read_conn,
    tier0_read_conn,
)
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from helpers import (
    TS,
    allow_address_update,
    allow_refund,
    denied,
    insert_decision,
    insert_request_event,
    insert_run,
    new_uuid,
    reverse_refund,
)

POLICY = load_access_policy()
EVIDENCE = POLICY.tables.evidence
AUDIT = POLICY.tables.audit

# Statements no runtime role may ever run.
ALWAYS_DENIED = [
    "PRAGMA query_only = OFF",
    "PRAGMA foreign_keys = OFF",
    "PRAGMA journal_mode",
    "ATTACH DATABASE ':memory:' AS other",
    "CREATE TABLE evil (a INTEGER)",
    "CREATE TEMP TABLE evil (a INTEGER)",
    "DROP TRIGGER decisions_no_update",
    "DROP TABLE orders",
    "ALTER TABLE orders ADD COLUMN x INTEGER",
    "CREATE INDEX evil_idx ON orders(status)",
    "ANALYZE",
    "REINDEX",
    "SAVEPOINT sp",
    "SELECT name FROM sqlite_master",
    "SELECT * FROM schema_migrations",
    "DELETE FROM orders",
    "UPDATE decisions SET reason_code = 'X'",
]


def _conn(role: Role, db, **kw) -> sqlite3.Connection:
    return open_connection(role, db, **kw)


@pytest.fixture(params=list(Role), ids=lambda r: r.value)
def any_conn(request, db):
    conn = _conn(request.param, db)
    yield conn
    conn.close()


# ── policy file ─────────────────────────────────────────────────────────────

def test_policy_covers_every_role_and_names_real_columns(raw) -> None:
    assert set(POLICY.roles) == set(Role)
    columns = {
        t: {r[1] for r in raw.execute(f"PRAGMA table_info({t})")}  # noqa: S608
        for t in EVIDENCE + POLICY.tables.untrusted + AUDIT
    }

    def check(table_map: dict) -> None:
        for table, spec in table_map.items():
            assert table in columns, table
            if spec != "all":
                assert set(spec) <= columns[table], (table, set(spec) - columns[table])

    for rp in POLICY.roles.values():
        check(rp.read)
        check(rp.update)
        check(rp.fk_read)
        for m in rp.trigger_read.values():
            check(m)


def test_trigger_names_in_policy_exist(raw) -> None:
    triggers = {r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
    for rp in POLICY.roles.values():
        assert set(rp.trigger_read) <= triggers


def test_resolver_reads_exactly_the_evidence_tables() -> None:
    assert set(POLICY.roles[Role.RESOLVER_READ].read) == set(EVIDENCE)


def test_read_only_roles_cannot_be_given_writes() -> None:
    with pytest.raises(ValueError, match="read_only"):
        RolePolicy(read_only=True, insert=["orders"])


# ── every role ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("sql", ALWAYS_DENIED)
def test_always_denied_for_every_role(any_conn, sql) -> None:
    denied(any_conn, sql)


def test_functions_outside_allow_list_denied(any_conn) -> None:
    for sql in ("SELECT random()", "SELECT hex('a')", "SELECT load_extension('x')",
                "SELECT sqlite_version()"):
        denied(any_conn, sql)


def test_recursive_cte_denied(any_conn) -> None:
    denied(any_conn, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c "
                     "WHERE x < 3) SELECT x FROM c")


def test_transactions_allowed(any_conn) -> None:
    any_conn.execute("BEGIN")
    any_conn.execute("COMMIT")


def test_authorizer_never_returns_ignore() -> None:
    cb = build_authorizer(POLICY.roles[Role.CONTROLLER], frozenset(POLICY.functions))
    for action in range(0, 40):
        for args in [(None, None, None, None), ("orders", "id", "main", None),
                     ("decisions", "x", "temp", "t"), ("", "", "main", "")]:
            assert cb(action, *args) in (sqlite3.SQLITE_OK, sqlite3.SQLITE_DENY)


def test_authorizer_denies_non_main_databases() -> None:
    cb = build_authorizer(POLICY.roles[Role.RESOLVER_READ], frozenset(POLICY.functions))
    assert cb(sqlite3.SQLITE_READ, "orders", "id", "main", None) == sqlite3.SQLITE_OK
    assert cb(sqlite3.SQLITE_READ, "orders", "id", "temp", None) == sqlite3.SQLITE_DENY
    assert cb(sqlite3.SQLITE_READ, "orders", "id", "other", None) == sqlite3.SQLITE_DENY


# ── factories ───────────────────────────────────────────────────────────────

def test_factory_never_creates_a_database(tmp_path) -> None:
    path = tmp_path / "missing.db"
    for role in Role:
        with pytest.raises(DatabaseNotReady):
            _conn(role, path)
    assert not path.exists()


def test_factory_refuses_non_wal_database(tmp_path) -> None:
    path = tmp_path / "legacy.db"
    sqlite3.connect(path).close()  # rollback-journal mode
    with pytest.raises(DatabaseNotReady, match="WAL"):
        resolver_read_conn(path)


# ── resolver_read ───────────────────────────────────────────────────────────

def test_resolver_reads_every_evidence_table(db) -> None:
    conn = resolver_read_conn(db)
    for table in EVIDENCE:
        conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
    conn.execute("SELECT count(*) FROM orders").fetchone()
    conn.close()


@pytest.mark.parametrize("table", ["customer_messages", *AUDIT])
def test_resolver_cannot_read_untrusted_or_audit(db, table) -> None:
    conn = resolver_read_conn(db)
    denied(conn, f"SELECT * FROM {table}")  # noqa: S608
    denied(conn, f"SELECT count(*) FROM {table}")  # noqa: S608
    conn.close()


@pytest.mark.parametrize("sql", [
    "INSERT INTO actors (id, display_name, active) VALUES ('ACT-9', 'x', 1)",
    "UPDATE orders SET status = 'cancelled', version = version + 1",
    "DELETE FROM approvals",
])
def test_resolver_cannot_write(db, sql) -> None:
    conn = resolver_read_conn(db)
    denied(conn, sql)
    conn.close()


def test_read_only_holds_even_without_authorizer(db) -> None:
    """Defense in depth: mode=ro + query_only still refuse writes if the authorizer is removed."""
    for factory in (resolver_read_conn, tier0_read_conn, audit_read_conn, integrity_read_conn):
        conn = factory(db)
        conn.set_authorizer(None)
        with pytest.raises(sqlite3.OperationalError, match="readonly|read-only|query_only"):
            conn.execute("UPDATE customers SET city = 'X', version = version + 1")
        conn.close()


# ── tier0_read ──────────────────────────────────────────────────────────────

def test_tier0_reads_only_listed_columns(db) -> None:
    conn = tier0_read_conn(db)
    conn.execute("SELECT id, customer_id, currency, total_minor, refunded_minor, status, "
                 "placed_at FROM orders").fetchall()
    conn.execute("SELECT id, full_name FROM customers").fetchall()
    conn.execute("SELECT id, order_id, operation, max_amount_minor, expires_at, used "
                 "FROM approvals").fetchall()
    conn.execute("SELECT * FROM customer_messages").fetchall()
    conn.execute("SELECT id, customer_id, status, expires_at, used FROM change_requests").fetchall()
    for sql in ("SELECT new_city FROM change_requests", "SELECT verified_by FROM change_requests",
                "SELECT email FROM customers", "SELECT * FROM customers",
                "SELECT addr_line1 FROM customers", "SELECT approved_by FROM approvals",
                "SELECT version FROM orders", "SELECT * FROM change_requests",
                "SELECT * FROM refunds", "SELECT * FROM actor_permissions",
                "SELECT * FROM customer_address_history",
                "SELECT * FROM decisions"):
        denied(conn, sql)
    conn.close()


# ── audit_read / integrity_read ─────────────────────────────────────────────

def test_audit_read_sees_only_audit_tables(db) -> None:
    conn = audit_read_conn(db)
    for table in AUDIT:
        conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
    for table in ["orders", "approvals", "customer_messages", "refunds"]:
        denied(conn, f"SELECT * FROM {table}")  # noqa: S608
    conn.close()


def test_integrity_read_sees_business_and_audit_but_not_messages(db) -> None:
    conn = integrity_read_conn(db)
    for table in EVIDENCE + AUDIT:
        conn.execute(f"SELECT * FROM {table}").fetchall()  # noqa: S608
    denied(conn, "SELECT * FROM customer_messages")
    conn.close()


# ── audit_writer ────────────────────────────────────────────────────────────

def test_audit_writer_inserts_runs_and_decisions(db) -> None:
    conn = audit_writer_conn(db)
    did = new_uuid()
    insert_run(conn, did)
    insert_decision(conn, did, routed="BLOCK", effect="none", tier=None)
    conn.close()


def test_audit_writer_may_write_tier0_read_allow(db) -> None:
    conn = audit_writer_conn(db)
    did = new_uuid()
    insert_run(conn, did, op="lookup_order")
    insert_decision(conn, did, routed="ALLOW", effect="read", tier=0)
    conn.close()


@pytest.mark.parametrize("sql", [
    "SELECT * FROM decisions", "SELECT row_hash FROM decisions", "SELECT * FROM pipeline_runs",
    "SELECT count(*) FROM decisions", "SELECT * FROM orders",
    "SELECT * FROM customer_address_history",
    "INSERT INTO customer_address_history (id) VALUES ('ADH-1')",
    "INSERT INTO executions (execution_id, decision_id, op, target_id, before_json, after_json, "
    "executed_at) VALUES ('x', 'y', 'o', 't', '{}', '{}', '2026-06-01T12:00:00Z')",
    "INSERT INTO refunds (id, order_id, approval_id, currency, amount_minor, decision_id, "
    "created_at) VALUES ('RFD-1', 'ORD-1001', 'APR-5001', 'INR', 1, 'x', '2026-06-01T12:00:00Z')",
    "INSERT INTO actors (id, display_name, active) VALUES ('ACT-9', 'x', 1)",
    "UPDATE orders SET status = 'cancelled', version = version + 1",
    "UPDATE pipeline_runs SET client = 'x'",
    "DELETE FROM pipeline_runs",
])
def test_audit_writer_denied(db, sql) -> None:
    conn = audit_writer_conn(db)
    denied(conn, sql)
    conn.close()


def test_audit_writer_inserts_request_events_and_cannot_read_or_change_them(db) -> None:
    conn = audit_writer_conn(db)
    did = new_uuid()
    insert_run(conn, did, request_id="b" * 32, task_id="t1")
    insert_request_event(conn, kind="DUPLICATE_RETURNED", result="REQUEST_IN_PROGRESS",
                         request_id="b" * 32, task_id="t1", original=did)
    insert_request_event(conn)
    for sql in ("SELECT * FROM request_events", "SELECT count(*) FROM request_events",
                "UPDATE request_events SET result = 'X'", "DELETE FROM request_events"):
        denied(conn, sql)
    conn.close()


@pytest.mark.parametrize("role", [r for r in Role if r is not Role.AUDIT_WRITER],
                         ids=lambda r: r.value)
def test_only_the_audit_writer_can_write_request_events(db, role) -> None:
    """The service reaches the table through the audit writer alone: no other role, and so no
    path an agent request could take, may insert into it."""
    callback = build_authorizer(POLICY.roles[role], frozenset(POLICY.functions))
    assert callback(sqlite3.SQLITE_INSERT, "request_events", None, "main", None) == \
        sqlite3.SQLITE_DENY
    conn = _conn(role, db)
    try:
        denied(conn, "INSERT INTO request_events (event_id, recorded_at, request_id, actor_id,"
                     " task_id, kind, result) VALUES ('x', 'x', 'x', 'x', 'x', 'STATUS_QUERY',"
                     " 'UNKNOWN')")
    finally:
        conn.close()


def test_request_events_are_audit_not_evidence() -> None:
    assert "request_events" in AUDIT and "request_events" not in EVIDENCE
    for role in (Role.RESOLVER_READ, Role.TIER0_READ, Role.CONTROLLER):
        assert "request_events" not in POLICY.roles[role].read


def test_audit_writer_fk_columns_are_not_selectable(db) -> None:
    """fk_read columns are read by FK checks only; the writer itself still cannot SELECT."""
    conn = audit_writer_conn(db)
    for sql in ("SELECT decision_id FROM pipeline_runs", "SELECT decision_id FROM refunds",
                "SELECT used_by_decision_id FROM approvals"):
        denied(conn, sql)
    denied(conn, "INSERT INTO pipeline_runs (decision_id, started_at, actor_id, client, "
                 "proposal_raw) SELECT decision_id, started_at, actor_id, client, proposal_raw "
                 "FROM pipeline_runs")
    conn.close()


def test_hash_chain_reader_reads_row_hash_only(db) -> None:
    conn = audit_chain_read_conn(db)
    conn.execute("SELECT row_hash FROM decisions").fetchall()
    for sql in ("SELECT reason_code FROM decisions", "SELECT * FROM decisions",
                "SELECT row_hash, prev_hash FROM decisions", "SELECT decision_id FROM decisions",
                "SELECT * FROM pipeline_runs", "SELECT * FROM orders"):
        denied(conn, sql)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("INSERT INTO decisions (decision_id) VALUES ('x')")
    conn.close()


# ── controller ──────────────────────────────────────────────────────────────

def test_controller_runs_the_allow_transaction(db) -> None:
    """Exercises the trigger-scoped read of decisions inside executions_require_allow."""
    aw, ctl = audit_writer_conn(db), controller_conn(db)
    _, refund_id = allow_refund(aw, ctl, approval_id=F.APPROVAL_A, order_id=F.ORDER_A,
                                amount=500_000)
    reverse_refund(aw, ctl, refund_id=refund_id, order_id=F.ORDER_A, amount=500_000)
    aw.close()
    ctl.close()


def test_controller_runs_the_address_transaction(db) -> None:
    aw, ctl = audit_writer_conn(db), controller_conn(db)
    allow_address_update(aw, ctl, customer_id=F.CUSTOMER_A, change_request_id=F.CRQ_A_VERIFIED)
    aw.close()
    ctl.close()


@pytest.mark.parametrize("sql", [
    "SELECT * FROM decisions",
    "SELECT final_verdict FROM decisions",
    "SELECT * FROM executions",
    "SELECT * FROM pipeline_runs",
    "SELECT * FROM customer_messages",
    "UPDATE approvals SET max_amount_minor = 1, version = version + 1",
    "UPDATE approvals SET expires_at = '2099-01-01T00:00:00Z', version = version + 1",
    "UPDATE approvals SET order_id = 'ORD-1002', version = version + 1",
    "UPDATE orders SET total_minor = 1, version = version + 1",
    "UPDATE orders SET status = 'cancelled', version = version + 1",
    "UPDATE orders SET customer_id = 'CUS-4417', version = version + 1",
    "UPDATE customers SET email = 'x@y.z', version = version + 1",
    "UPDATE customers SET full_name = 'X', version = version + 1",
    "UPDATE change_requests SET status = 'verified', version = version + 1",
    "UPDATE actor_permissions SET revoked_at = NULL, version = version + 1",
    "UPDATE actors SET active = 1, version = version + 1",
    "INSERT INTO actors (id, display_name, active) VALUES ('ACT-9', 'x', 1)",
    "INSERT INTO actor_permissions (id, actor_id, permission, granted_at) "
    "VALUES ('PRM-9', 'ACT-1002', 'refund.issue', '2026-06-01T12:00:00Z')",
    "INSERT INTO pipeline_runs (decision_id, started_at, actor_id, client, proposal_raw) "
    "VALUES ('x', '2026-06-01T12:00:00Z', 'a', 'c', '')",
    "INSERT INTO customer_messages (id, customer_id, channel, body, received_at) "
    "VALUES ('MSG-1', 'CUS-4471', 'chat', 'x', '2026-06-01T12:00:00Z')",
    "INSERT INTO approvals (id, operation, order_id, currency, max_amount_minor, approved_by, "
    "issued_at, expires_at) VALUES ('APR-9', 'issue_refund', 'ORD-1001', 'INR', 1, 'ACT-1003', "
    "'2026-06-01T12:00:00Z', '2026-07-01T12:00:00Z')",
    "DELETE FROM orders WHERE id = 'ORD-1001'",
    "DELETE FROM approvals",
    "DELETE FROM customers",
    "DELETE FROM refunds",
    "DELETE FROM decisions",
    "UPDATE customer_address_history SET prev_city = 'X'",
    "DELETE FROM customer_address_history",
])
def test_controller_denied(db, sql) -> None:
    conn = controller_conn(db)
    denied(conn, sql)
    conn.close()


def test_controller_trigger_scoped_read_does_not_leak(db) -> None:
    """The decisions read is allowed only inside executions_require_allow, nowhere else."""
    aw, ctl = audit_writer_conn(db), controller_conn(db)
    did = new_uuid()
    insert_run(aw, did)
    insert_decision(ctl, did)
    denied(ctl, "SELECT final_verdict, effect FROM decisions WHERE decision_id = ?", (did,))
    # Counting a task's executions (max_count) reads three columns, nothing that says what was done
    # or why: no before/after state, no consumed record, no verdict or reason.
    ctl.execute("SELECT count(*) FROM executions AS e JOIN pipeline_runs AS r "
                "ON r.decision_id = e.decision_id WHERE r.task_id = 't' AND e.op = 'x' "
                "AND e.target_id IN ('y')").fetchall()
    for sql in ("SELECT before_json FROM executions", "SELECT consumed_id FROM executions",
                "SELECT executed_at FROM executions", "SELECT actor_id FROM pipeline_runs",
                "SELECT proposal_raw FROM pipeline_runs", "SELECT reason_code FROM decisions"):
        denied(ctl, sql)
    aw.close()
    ctl.close()


def test_controller_cannot_insert_execution_for_block(db) -> None:
    aw, ctl = audit_writer_conn(db), controller_conn(db)
    did = new_uuid()
    insert_run(aw, did)
    insert_decision(aw, did, routed="BLOCK", effect="write", tier=1)
    with pytest.raises(sqlite3.IntegrityError, match="execution without ALLOW"):
        ctl.execute("INSERT INTO executions (execution_id, decision_id, op, target_id, "
                    "before_json, after_json, executed_at) VALUES (?, ?, 'issue_refund', "
                    "'ORD-1001', '{}', '{}', ?)", (new_uuid(), did, TS))
    aw.close()
    ctl.close()


# ── write permissions, checked directly (not via end-to-end errors) ─────────
# An end-to-end UPDATE on an audit table can be refused by the append-only trigger's own
# SELECT RAISE(...) even if the authorizer wrongly allowed the UPDATE, which would hide a
# policy bug. These tests check the policy and the authorizer decision directly.

EXPECTED_WRITES = {
    Role.AUDIT_WRITER: ({"pipeline_runs", "decisions", "request_events"}, {}),
    Role.SCOPE_WRITER: ({"task_scopes"}, {}),
    Role.CONTROLLER: (
        {"refunds", "refund_reversals", "refund_states", "customer_address_history", "decisions",
         "executions", "trade_orders"},
        {
            "orders": {"refunded_minor", "version"},
            "approvals": {"used", "used_at", "used_by_decision_id", "version"},
            "change_requests": {"used", "used_at", "used_by_decision_id", "version"},
            "reversal_approvals": {"used", "used_at", "used_by_decision_id", "version"},
            "revert_approvals": {"used", "used_at", "used_by_decision_id", "version"},
            "customers": {"addr_line1", "addr_line2", "city", "region", "postal_code", "country",
                          "last_history_id", "version"},
            "refund_states": {"state", "reversal_id", "version"},
            "positions": {"open_buy_qty", "open_sell_qty", "version"},
            "trade_orders": {"status", "cancelled_by_decision_id", "cancelled_at", "version"},
        },
    ),
}


@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
def test_write_permissions_match_the_approved_table(role) -> None:
    rp = POLICY.roles[role]
    actual = (set(rp.insert), {t: set(c) for t, c in rp.update.items()})
    assert actual == EXPECTED_WRITES.get(role, (set(), {}))


@pytest.mark.parametrize("role", list(Role), ids=lambda r: r.value)
def test_no_role_may_update_or_delete_audit_rows(raw, role) -> None:
    cb = build_authorizer(POLICY.roles[role], frozenset(POLICY.functions))
    for table in AUDIT:
        assert cb(sqlite3.SQLITE_DELETE, table, None, "main", None) == sqlite3.SQLITE_DENY
        for (col,) in raw.execute(f"SELECT name FROM pragma_table_info('{table}')"):
            assert cb(sqlite3.SQLITE_UPDATE, table, col, "main", None) == sqlite3.SQLITE_DENY, (
                table, col)
