"""Read-only connections on a WAL database (Windows included), with and without -wal/-shm."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from anglers_guardrail.db.connections import (
    DatabaseNotReady,
    audit_chain_read_conn,
    audit_read_conn,
    integrity_read_conn,
    resolver_read_conn,
    tier0_read_conn,
)
from anglers_guardrail.db.migrate import migration_conn
from anglers_guardrail.domains.ecommerce.seed import Fixture as F

READ_ONLY_FACTORIES = [resolver_read_conn, tier0_read_conn, audit_read_conn,
                       integrity_read_conn, audit_chain_read_conn]


def _sidecars(db: Path) -> tuple[Path, Path]:
    return db.with_name(db.name + "-wal"), db.with_name(db.name + "-shm")


def _read_order_total(db: Path) -> int:
    conn = resolver_read_conn(db)
    try:
        return conn.execute("SELECT total_minor FROM orders WHERE id = ?",
                            (F.ORDER_A,)).fetchone()[0]
    finally:
        conn.close()


def test_open_read_only_when_wal_and_shm_do_not_exist(db) -> None:
    wal, shm = _sidecars(db)
    assert not wal.exists() and not shm.exists(), "sidecars should be gone after clean close"
    for factory in READ_ONLY_FACTORIES:
        conn = factory(db)
        conn.execute("BEGIN")
        conn.execute("COMMIT")
        conn.close()
    assert _read_order_total(db) == 2_000_000


def test_open_read_only_while_wal_and_shm_exist(db) -> None:
    writer = migration_conn(db)
    writer.execute("SELECT count(*) FROM orders").fetchone()
    wal, shm = _sidecars(db)
    assert wal.exists() and shm.exists()
    for factory in READ_ONLY_FACTORIES:
        factory(db).close()
    assert _read_order_total(db) == 2_000_000
    writer.close()


def test_reader_sees_committed_snapshot_while_writer_holds_lock(db) -> None:
    writer = migration_conn(db)
    writer.execute("BEGIN IMMEDIATE")
    writer.execute("UPDATE customers SET full_name = 'A. Verma', version = version + 1 "
                   "WHERE id = ?", (F.CUSTOMER_A,))
    reader = resolver_read_conn(db, busy_timeout_s=0.5)
    name = reader.execute("SELECT full_name FROM customers WHERE id = ?",
                          (F.CUSTOMER_A,)).fetchone()[0]
    assert name == "Asha Verma"  # uncommitted write is invisible, and the read does not block
    writer.execute("COMMIT")
    name = reader.execute("SELECT full_name FROM customers WHERE id = ?",
                          (F.CUSTOMER_A,)).fetchone()[0]
    assert name == "A. Verma"
    reader.close()
    writer.close()


def test_read_only_connection_never_falls_back_to_writable(db) -> None:
    conn = resolver_read_conn(db)
    conn.set_authorizer(None)
    conn.execute("PRAGMA query_only = OFF")  # even with query_only lifted, mode=ro holds
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        conn.execute("UPDATE customers SET city = 'X', version = version + 1")
    conn.close()


def test_read_only_open_does_not_create_missing_file(tmp_path) -> None:
    path = tmp_path / "nope.db"
    with pytest.raises(DatabaseNotReady):
        resolver_read_conn(path)
    assert not path.exists()
