"""CHECK, UNIQUE and FOREIGN KEY constraints (on an unrestricted connection)."""

from __future__ import annotations

import sqlite3

import pytest

from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from helpers import TS, aborts, allow_refund, insert_decision, insert_run, new_uuid


@pytest.mark.parametrize("bad_id", ["ORD-4abc", "ORD-", "ORD-12a", "ORD-1 ", "ORD--1", "ord-1",
                                    "ORD-١٢", "ORD-" + "9" * 30])
def test_order_ids_are_prefix_plus_digits_only(raw, bad_id) -> None:
    aborts(raw, "INSERT INTO orders (id, customer_id, currency, total_minor, status, placed_at) "
                "VALUES (?, ?, 'INR', 100, 'placed', ?)", (bad_id, F.CUSTOMER_A, TS), "CHECK")


def test_valid_order_id_accepted(raw) -> None:
    raw.execute("INSERT INTO orders (id, customer_id, currency, total_minor, status, placed_at) "
                "VALUES ('ORD-123', ?, 'INR', 100, 'placed', ?)", (F.CUSTOMER_A, TS))


@pytest.mark.parametrize(("table", "bad_id"), [
    ("actors", "ACT-12x"), ("actors", "ACT-"), ("actors", "USR-12"),
])
def test_other_id_prefixes_digits_only(raw, table, bad_id) -> None:
    aborts(raw, f"INSERT INTO {table} (id, display_name, active) VALUES (?, 'x', 1)",  # noqa: S608
           (bad_id,), "CHECK")


def test_approval_and_message_ids_digits_only(raw) -> None:
    aborts(raw, "INSERT INTO approvals (id, operation, order_id, currency, max_amount_minor, "
                "approved_by, issued_at, expires_at) VALUES ('APR-5x', 'issue_refund', ?, 'INR', "
                "1, ?, ?, '2026-07-01T00:00:00Z')", (F.ORDER_A, F.MANAGER, TS), "CHECK")
    aborts(raw, "INSERT INTO customer_messages (id, customer_id, channel, body, received_at) "
                "VALUES ('MSG-9a', ?, 'chat', 'hi', ?)", (F.CUSTOMER_A, TS), "CHECK")


@pytest.mark.parametrize("bad_ts", ["2026-06-01 12:00:00", "2026-06-01T12:00:00+00:00",
                                    "2026-06-01T12:00Z", "yesterday"])
def test_timestamps_have_one_fixed_format(raw, bad_ts) -> None:
    aborts(raw, "INSERT INTO orders (id, customer_id, currency, total_minor, status, placed_at) "
                "VALUES ('ORD-77', ?, 'INR', 100, 'placed', ?)", (F.CUSTOMER_A, bad_ts), "CHECK")


def test_strict_tables_reject_wrong_types(raw) -> None:
    aborts(raw, "INSERT INTO orders (id, customer_id, currency, total_minor, status, placed_at) "
                "VALUES ('ORD-78', ?, 'INR', '100abc', 'placed', ?)", (F.CUSTOMER_A, TS))


def test_refunded_cannot_exceed_total(raw) -> None:
    raw.execute("DROP TRIGGER orders_refunded_matches_ledger")  # isolate the CHECK
    aborts(raw, "UPDATE orders SET refunded_minor = total_minor + 1, version = version + 1 "
                "WHERE id = ?", (F.ORDER_A,), "CHECK")


def test_approval_used_fields_must_be_consistent(raw) -> None:
    aborts(raw, "UPDATE approvals SET used = 1, version = version + 1 WHERE id = ?",
           (F.APPROVAL_A,), "CHECK")


def test_change_request_rules(raw) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did)
    # A pending request cannot be marked used.
    aborts(raw, "UPDATE change_requests SET used = 1, used_at = ?, used_by_decision_id = ?, "
                "version = version + 1 WHERE id = ?", (TS, did, F.CRQ_A_PENDING), "CHECK")
    # verified requires verified_by and verified_at.
    aborts(raw, "UPDATE change_requests SET verified_by = NULL, version = version + 1 WHERE id = ?",
           (F.CRQ_A_VERIFIED,), "CHECK")


@pytest.mark.parametrize(("routed", "final", "ok"), [
    ("ALLOW", "ALLOW", True), ("ALLOW", "BLOCK", True), ("BLOCK", "BLOCK", True),
    ("BLOCK", "ALLOW", False), ("ESCALATE", "BLOCK", False), ("ALLOW", "ESCALATE", False),
    ("REQUEST_EVIDENCE", "ALLOW", False),
])
def test_only_allow_to_block_downgrade(raw, routed, final, ok) -> None:
    did = new_uuid()
    insert_run(raw, did)
    if ok:
        insert_decision(raw, did, routed=routed, final=final)
    else:
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            insert_decision(raw, did, routed=routed, final=final)


@pytest.mark.parametrize(("kwargs", "ok"), [
    ({"tier": 2}, False),
    ({"tier": 3}, False),
    ({"tier": None}, False),
    ({"contract_hash": None}, False),
    ({"policy_hash": None}, False),
    ({"effect": "read", "tier": 1}, False),
    ({"effect": "write", "tier": 0}, False),
    ({"effect": "none", "tier": None}, False),
    ({"effect": "read", "tier": 0}, True),
    ({"effect": "write", "tier": 1}, True),
])
def test_allow_decision_rules(raw, kwargs, ok) -> None:
    did = new_uuid()
    insert_run(raw, did)
    if ok:
        insert_decision(raw, did, routed="ALLOW", **kwargs)
    else:
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            insert_decision(raw, did, routed="ALLOW", **kwargs)


def test_escalate_may_record_high_tier(raw) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did, routed="ESCALATE", tier=2)


def test_decision_requires_run_row(raw) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        insert_decision(raw, new_uuid())


def test_decision_id_must_be_uuid(raw) -> None:
    aborts(raw, "INSERT INTO pipeline_runs (decision_id, started_at, actor_id, client, "
                "proposal_raw) VALUES ('not-a-uuid', ?, 'ACT-1001', 'test', '')", (TS,), "CHECK")


def test_unparseable_raw_proposal_is_still_loggable(raw) -> None:
    raw.execute("INSERT INTO pipeline_runs (decision_id, started_at, actor_id, client, "
                "proposal_raw) VALUES (?, ?, 'ACT-1001', 'test', '{not json')", (new_uuid(), TS))


def test_second_refund_for_same_approval_rejected_by_unique(raw) -> None:
    _, refund_id = allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A,
                                amount=100_000)
    raw.execute("DROP TRIGGER refunds_require_consumed_approval")  # isolate UNIQUE
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did)
    aborts(raw, "INSERT INTO refunds (id, order_id, approval_id, currency, amount_minor, "
                "decision_id, created_at) VALUES ('RFD-999999', ?, ?, 'INR', 1, ?, ?)",
           (F.ORDER_A, F.APPROVAL_A, did, TS), "UNIQUE")


def test_refund_with_unknown_decision_fails_at_commit(raw) -> None:
    raw.execute("DROP TRIGGER refunds_require_consumed_approval")
    raw.execute("BEGIN")
    raw.execute("INSERT INTO refunds (id, order_id, approval_id, currency, amount_minor, "
                "decision_id, created_at) VALUES ('RFD-888888', ?, ?, 'INR', 1, ?, ?)",
                (F.ORDER_A, F.APPROVAL_A, new_uuid(), TS))
    with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
        raw.execute("COMMIT")
    raw.execute("ROLLBACK")


def test_refund_can_be_reversed_only_once(raw) -> None:
    _, refund_id = allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A,
                                amount=100_000)
    for n, expect_ok in ((1, True), (2, False)):
        did = new_uuid()
        insert_run(raw, did)
        insert_decision(raw, did)
        sql = ("INSERT INTO refund_reversals (id, refund_id, decision_id, created_at) "
               "VALUES (?, ?, ?, ?)")
        params = (f"RRV-77{n}", refund_id, did, TS)
        if expect_ok:
            raw.execute(sql, params)
        else:
            aborts(raw, sql, params, "UNIQUE")
