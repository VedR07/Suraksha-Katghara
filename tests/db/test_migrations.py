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
    "pipeline_runs", "decisions",
    "executions", "schema_migrations",
}


def test_fresh_migrate_applies_all_in_wal_mode(tmp_path, clock) -> None:
    path = tmp_path / "x.db"
    assert migrate(path, clock=clock) == [1, 2]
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
