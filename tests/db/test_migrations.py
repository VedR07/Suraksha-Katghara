"""Migration runner: WAL, idempotence, checksums, atomicity, STRICT tables."""

from __future__ import annotations

import sqlite3

import pytest

from anglers_guardrail.db import migrate as migrate_mod
from anglers_guardrail.db.migrate import (
    Migration,
    MigrationError,
    load_migrations,
    migrate,
    migration_conn,
    split_statements,
)

EXPECTED_TABLES = {
    "actors", "actor_permissions", "customers", "orders", "approvals", "change_requests",
    "refunds", "refund_reversals", "customer_address_history", "customer_messages",
    "pipeline_runs", "decisions", "request_events", "task_scopes",
    "executions", "schema_migrations",
    # M8: the reversal tables of the e-commerce pack and the trading pack's tables
    "reversal_approvals", "revert_approvals", "refund_states",
    "desks", "instruments", "reference_prices", "positions", "mandates", "trade_orders",
    "desk_notes",
}

RUN_SQL = ("INSERT INTO pipeline_runs (decision_id, started_at, actor_id, client, proposal_raw,"
           " task_id, request_id, request_digest) "
           "VALUES (?, '2026-06-01T12:00:00Z', ?, 'test', '{}', ?, ?, ?)")
EVENT_SQL = ("INSERT INTO request_events (event_id, recorded_at, request_id, actor_id, task_id,"
             " original_decision_id, kind, result) "
             "VALUES (?, '2026-06-01T12:00:00Z', ?, 'ACT-1001', 't', ?, ?, ?)")
RID, RID2, DG = "a" * 32, "b" * 32, "d" * 64
U = [f"00000000-0000-4000-8000-{i:012d}" for i in range(1, 9)]


def test_003_request_ids_are_checked_and_unique_per_actor_task(raw) -> None:
    raw.execute(RUN_SQL, (U[0], "ACT-1001", "t", RID, DG))
    with pytest.raises(sqlite3.IntegrityError):
        raw.execute(RUN_SQL, (U[1], "ACT-1001", "t", RID, DG))
    raw.execute(RUN_SQL, (U[1], "ACT-1001", "t2", RID, DG))
    raw.execute(RUN_SQL, (U[2], "ACT-1002", "t", RID, DG))
    for bad in ("A" * 32, "a" * 31, "g" * 32, ""):
        with pytest.raises(sqlite3.IntegrityError):
            raw.execute(RUN_SQL, (U[3], "ACT-1001", "x", bad, DG))
    with pytest.raises(sqlite3.IntegrityError):
        raw.execute(RUN_SQL, (U[3], "ACT-1001", "x", RID2, "D" * 64))


def test_003_runs_without_a_request_id_are_not_constrained(raw) -> None:
    for u in U[:3]:
        raw.execute(RUN_SQL, (u, "ACT-1001", "t", None, None))


def test_003_request_events_are_checked(raw) -> None:
    raw.execute(RUN_SQL, (U[0], "ACT-1001", "t", RID, DG))
    raw.execute(EVENT_SQL, (U[4], RID, U[0], "DUPLICATE_RETURNED", "ALLOW_X"))
    raw.execute(EVENT_SQL, (U[5], RID, None, "STATUS_QUERY", "UNKNOWN"))
    with pytest.raises(sqlite3.IntegrityError):  # a duplicate names its original
        raw.execute(EVENT_SQL, (U[6], RID, None, "DUPLICATE_RETURNED", "X"))
    with pytest.raises(sqlite3.IntegrityError):  # unknown kind
        raw.execute(EVENT_SQL, (U[6], RID, None, "OTHER", "X"))
    with pytest.raises(sqlite3.IntegrityError):  # result charset
        raw.execute(EVENT_SQL, (U[6], RID, None, "STATUS_QUERY", "bad result"))
    with pytest.raises(sqlite3.IntegrityError):  # original must be a real run
        raw.execute(EVENT_SQL, (U[6], RID, U[7], "DUPLICATE_RETURNED", "X"))


def test_fresh_migrate_applies_all_in_wal_mode(tmp_path, clock) -> None:
    path = tmp_path / "x.db"
    assert migrate(path, clock=clock) == [1, 2, 3, 4, 5, 6, 7, 8]
    conn = migration_conn(path)
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    applied = conn.execute("SELECT version, sha256 FROM schema_migrations ORDER BY version")
    assert applied.fetchall() == [(m.version, m.sha256) for m in load_migrations()]
    conn.close()


def test_002_adds_a_checked_task_id(raw) -> None:
    cols = {r[1] for r in raw.execute("PRAGMA table_info(pipeline_runs)")}
    assert "task_id" in cols
    base = ("INSERT INTO pipeline_runs (decision_id, started_at, actor_id, client, proposal_raw,"
            " task_id) VALUES (?, '2026-06-01T12:00:00Z', 'ACT-1001', 'test', '{}', ?)")
    raw.execute(base, ("00000000-0000-4000-8000-000000000001", "task-1:a.b_C"))
    raw.execute(base, ("00000000-0000-4000-8000-000000000002", None))
    for bad in ("", "a b", "x" * 65, "t;DROP"):
        with pytest.raises(sqlite3.IntegrityError):
            raw.execute(base, ("00000000-0000-4000-8000-000000000003", bad))


DECISION_SQL = (
    "INSERT INTO decisions (decision_id, decided_at, effect, routed_verdict, final_verdict,"
    " reason_code, reasons_json, obligations_json, evidence_json, evidence_refs_json,"
    " missing_refs_json, latency_json) VALUES (?, '2026-06-01T12:00:00Z', 'none', 'BLOCK',"
    " 'BLOCK', 'X', '{}', '{}', '{}', '{}', '[]', '{}')")


def test_004_decisions_made_before_it_are_core_rules_version_1() -> None:
    conn = sqlite3.connect(":memory:")
    migrations = load_migrations()
    for m in migrations[:3]:
        for statement in split_statements(m.sql):
            conn.execute(statement)
    conn.execute(RUN_SQL, (U[0], "ACT-1001", "t", None, None))
    conn.execute(DECISION_SQL, (U[0],))  # a decision of the schema before 004
    for statement in split_statements(migrations[3].sql):
        conn.execute(statement)
    assert migrations[3].name == "core_rules_version"
    conn.execute(RUN_SQL, (U[1], "ACT-1001", "t", None, None))
    conn.execute(DECISION_SQL, (U[1],))  # inserted without saying: also 1
    assert conn.execute("SELECT decision_id, core_rules_version FROM decisions ORDER BY 1"
                        ).fetchall() == [(U[0], 1), (U[1], 1)]
    conn.execute(RUN_SQL, (U[2], "ACT-1001", "t", None, None))
    with_version = DECISION_SQL.replace(
        "latency_json)", "latency_json, core_rules_version)").replace(
        "'[]', '{}')", "'[]', '{}', ?)")
    for bad in (0, -1, None):
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(with_version, (U[2], bad))
    conn.execute(with_version, (U[2], 2))
    assert conn.execute("SELECT core_rules_version FROM decisions WHERE decision_id = ?",
                        (U[2],)).fetchone() == (2,)


def test_migrate_is_idempotent(db, clock) -> None:
    assert migrate(db, clock=clock) == []


def test_all_tables_exist_and_are_strict(raw) -> None:
    rows = raw.execute(
        "SELECT name, strict FROM pragma_table_list WHERE schema = 'main'"
    ).fetchall()
    tables = {name: strict for name, strict in rows if not name.startswith("sqlite_")}
    assert set(tables) == EXPECTED_TABLES
    assert all(tables.values()), f"non-STRICT tables: {[t for t, s in tables.items() if not s]}"


def test_changed_migration_is_refused(db, raw, clock) -> None:
    raw.execute("UPDATE schema_migrations SET sha256 = ? WHERE version = 1", ("0" * 64,))
    with pytest.raises(MigrationError, match="changed after it was applied"):
        migrate(db, clock=clock)


def test_unknown_applied_migration_is_refused(db, raw, clock) -> None:
    raw.execute(
        "INSERT INTO schema_migrations VALUES (99, 'future', ?, '2026-06-01T12:00:00Z')",
        ("f" * 64,),
    )
    with pytest.raises(MigrationError, match="unknown migrations"):
        migrate(db, clock=clock)


def test_failed_migration_rolls_back_entirely(tmp_path, clock, monkeypatch) -> None:
    sql = "CREATE TABLE ok_table (a INTEGER) STRICT;\nNOT VALID SQL;\n"
    bad = Migration(1, "bad", sql, "a" * 64)
    monkeypatch.setattr(migrate_mod, "load_migrations", lambda: [bad])
    path = tmp_path / "x.db"
    with pytest.raises(Exception, match="syntax error"):
        migrate(path, clock=clock)
    conn = migration_conn(path)
    names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "ok_table" not in names
    assert conn.execute("SELECT count(*) FROM schema_migrations").fetchone()[0] == 0
    conn.close()


def test_split_keeps_trigger_bodies_intact() -> None:
    statements = split_statements(load_migrations()[0].sql)
    triggers = [s for s in statements if "CREATE TRIGGER" in s.upper()]
    assert len(triggers) == 33
    assert all(s.upper().count("CREATE ") == 1 for s in statements)  # one statement each
    assert all(s.rstrip().endswith("END;") for s in triggers)


def test_split_rejects_incomplete_statement() -> None:
    with pytest.raises(MigrationError, match="incomplete"):
        split_statements("CREATE TABLE t (a INTEGER)")
