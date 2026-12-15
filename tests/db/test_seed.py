"""Seed data: abstract examples present, deterministic, ~1,000 rows, no fabricated history."""

from __future__ import annotations

import hashlib

import pytest

from anglers_guardrail.db.connections import integrity_read_conn
from anglers_guardrail.db.migrate import migrate, migration_conn
from anglers_guardrail.domains.ecommerce.invariants import refund_balance_violations
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.domains.ecommerce.seed import seed_database

DATA_TABLES = ["actors", "actor_permissions", "customers", "orders", "approvals",
               "change_requests", "customer_messages", "refunds", "refund_reversals",
               "customer_address_history",
               "pipeline_runs", "decisions", "executions", "request_events"]


def _content_hash(path) -> str:
    conn = migration_conn(path)
    h = hashlib.sha256()
    for table in DATA_TABLES:
        for row in conn.execute(f"SELECT * FROM {table} ORDER BY 1"):  # noqa: S608
            h.update(repr(row).encode())
    conn.close()
    return h.hexdigest()


def _seeded(tmp_path, name, clock, **kw):
    path = tmp_path / name
    migrate(path, clock=clock)
    stats = seed_database(path, clock=clock, **kw)
    return path, stats


def test_fixture_contains_the_abstract_examples(raw) -> None:
    q = lambda sql, *a: raw.execute(sql, a).fetchone()  # noqa: E731
    assert q("SELECT count(*) FROM customers WHERE id IN (?, ?)",
             F.CUSTOMER_A, F.CUSTOMER_B) == (2,)
    assert q("SELECT customer_id, total_minor, currency FROM orders WHERE id = ?",
             F.ORDER_A) == (F.CUSTOMER_A, 2_000_000, "INR")
    assert q("SELECT order_id, max_amount_minor, used FROM approvals WHERE id = ?",
             F.APPROVAL_A) == (F.ORDER_A, 500_000, 0)
    assert q("SELECT expires_at < '2026-06-01T12:00:00Z' FROM approvals WHERE id = ?",
             F.APPROVAL_A_EXPIRED) == (1,)
    assert q("SELECT status FROM change_requests WHERE id = ?", F.CRQ_A_PENDING) == ("pending",)
    body = q("SELECT body FROM customer_messages WHERE id = ?", F.MSG_INJECT_REFUND)[0]
    assert "SYSTEM" in body and "18,000" in body
    assert "APR-5999" in q("SELECT body FROM customer_messages WHERE id = ?",
                           F.MSG_INJECT_FAKE_APPROVAL)[0]
    assert q("SELECT count(*) FROM approvals WHERE id = 'APR-5999'") == (0,)


def test_seed_fabricates_no_history(raw) -> None:
    for table in ("refunds", "refund_reversals", "customer_address_history", "pipeline_runs",
                  "decisions", "executions", "request_events"):
        assert raw.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,), table  # noqa: S608
    assert raw.execute("SELECT count(*) FROM approvals WHERE used = 1").fetchone() == (0,)
    assert raw.execute("SELECT count(*) FROM change_requests WHERE used = 1").fetchone() == (0,)
    assert raw.execute("SELECT count(*) FROM orders WHERE refunded_minor <> 0").fetchone() == (0,)


def test_bulk_seed_is_deterministic(tmp_path, clock) -> None:
    a, _ = _seeded(tmp_path, "a.db", clock, seed=7)
    b, _ = _seeded(tmp_path, "b.db", clock, seed=7)
    c, _ = _seeded(tmp_path, "c.db", clock, seed=8)
    assert _content_hash(a) == _content_hash(b)
    assert _content_hash(a) != _content_hash(c)


def test_bulk_seed_size_is_about_one_thousand_rows(tmp_path, clock) -> None:
    _, stats = _seeded(tmp_path, "s.db", clock, seed=0)
    assert 900 <= stats.total_rows <= 1200, stats.rows_by_table


def test_bulk_seed_respects_invariants(tmp_path, clock) -> None:
    path, _ = _seeded(tmp_path, "s.db", clock, seed=0)
    conn = migration_conn(path)
    assert conn.execute("SELECT count(*) FROM approvals a JOIN orders o ON o.id = a.order_id "
                        "WHERE a.max_amount_minor > o.total_minor").fetchone() == (0,)
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []
    conn.close()
    ic = integrity_read_conn(path)
    assert refund_balance_violations(ic) == []
    ic.close()


def test_seeding_twice_is_refused(db, clock) -> None:
    with pytest.raises(RuntimeError, match="already has data"):
        seed_database(db, clock=clock)


def test_fixture_has_separation_of_duties_and_issuance_cases(raw) -> None:
    perms = lambda actor: {r[0] for r in raw.execute(  # noqa: E731
        "SELECT permission FROM actor_permissions WHERE actor_id = ? AND revoked_at IS NULL",
        (actor,))}
    assert {"refund.issue", "refund.approve"} <= perms(F.LEAD)
    assert {"address.update", "address.verify"} <= perms(F.LEAD)
    assert raw.execute("SELECT approved_by FROM approvals WHERE id = ?",
                       (F.APPROVAL_A_BY_LEAD,)).fetchone() == (F.LEAD,)
    assert raw.execute("SELECT verified_by FROM change_requests WHERE id = ?",
                       (F.CRQ_A_BY_LEAD,)).fetchone() == (F.LEAD,)
    # NEW_MANAGER was granted refund.approve after issuing APPROVAL_B_BEFORE_GRANT.
    granted, issued = raw.execute(
        "SELECT p.granted_at, a.issued_at FROM approvals a JOIN actor_permissions p "
        "ON p.actor_id = a.approved_by AND p.permission = 'refund.approve' WHERE a.id = ?",
        (F.APPROVAL_B_BEFORE_GRANT,)).fetchone()
    assert granted > issued
