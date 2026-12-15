"""customer_address_history: the evidence source for a future address revert."""

from __future__ import annotations

import pytest

from anglers_guardrail.db.connections import (
    audit_writer_conn,
    controller_conn,
    load_access_policy,
    resolver_read_conn,
)
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from helpers import (
    ADDRESS_COLS,
    TS,
    aborts,
    allow_address_update,
    insert_address_history,
    insert_decision,
    insert_run,
    new_uuid,
)

ADDR_SQL = "SELECT " + ", ".join(ADDRESS_COLS) + " FROM customers WHERE id = ?"
PREV_SQL = ("SELECT " + ", ".join(f"prev_{c}" for c in ADDRESS_COLS)
            + " FROM customer_address_history WHERE replaced_by_decision_id = ?")


def test_history_is_evidence_and_audit_tables_are_not() -> None:
    tables = load_access_policy().tables
    assert "customer_address_history" in tables.evidence
    assert not set(tables.audit) & set(tables.evidence)


def test_address_update_records_the_replaced_address(db) -> None:
    aw, ctl = audit_writer_conn(db), controller_conn(db)
    before = ctl.execute(ADDR_SQL, (F.CUSTOMER_A,)).fetchone()
    did = allow_address_update(aw, ctl, customer_id=F.CUSTOMER_A,
                               change_request_id=F.CRQ_A_VERIFIED)
    after = ctl.execute(ADDR_SQL, (F.CUSTOMER_A,)).fetchone()
    assert after != before and after[2] == "Bengaluru"
    # The history row holds exactly the replaced address: enough to revert.
    assert ctl.execute(PREV_SQL, (did,)).fetchone() == before
    aw.close()
    ctl.close()


def test_resolver_can_read_history(db) -> None:
    aw, ctl = audit_writer_conn(db), controller_conn(db)
    did = allow_address_update(aw, ctl, customer_id=F.CUSTOMER_A,
                               change_request_id=F.CRQ_A_VERIFIED)
    aw.close()
    ctl.close()
    rc = resolver_read_conn(db)
    row = rc.execute("SELECT customer_id, version FROM customer_address_history "
                     "WHERE replaced_by_decision_id = ?", (did,)).fetchone()
    assert row == (F.CUSTOMER_A, 1)
    rc.close()


def test_address_change_without_history_is_rejected(raw) -> None:
    aborts(raw, "UPDATE customers SET city = 'Nagpur', version = version + 1 WHERE id = ?",
           (F.CUSTOMER_A,), "requires a history row")


def test_stale_history_does_not_authorize_a_second_change(raw) -> None:
    allow_address_update(raw, raw, customer_id=F.CUSTOMER_A, change_request_id=F.CRQ_A_VERIFIED)
    # The latest history row records the *original* address, not the current one.
    aborts(raw, "UPDATE customers SET city = 'Nagpur', version = version + 1 WHERE id = ?",
           (F.CUSTOMER_A,), "requires a history row")


def test_history_must_record_the_current_address(raw) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did)
    aborts(raw, "INSERT INTO customer_address_history (id, customer_id, prev_addr_line1, "
                "prev_addr_line2, prev_city, prev_region, prev_postal_code, prev_country, "
                "replaced_by_decision_id, recorded_at) VALUES ('ADH-77', ?, 'fake', '', 'X', "
                "'Y', '1', 'IN', ?, ?)", (F.CUSTOMER_A, did, TS), "current address")


def test_one_history_row_per_decision(raw) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did)
    insert_address_history(raw, F.CUSTOMER_A, did)
    with pytest.raises(Exception, match="UNIQUE"):
        insert_address_history(raw, F.CUSTOMER_A, did)


def test_history_ids_digits_only(raw) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did)
    aborts(raw, "INSERT INTO customer_address_history (id, customer_id, prev_addr_line1, "
                "prev_addr_line2, prev_city, prev_region, prev_postal_code, prev_country, "
                "replaced_by_decision_id, recorded_at) SELECT 'ADH-1x', id, addr_line1, "
                "addr_line2, city, region, postal_code, country, ?, ? FROM customers "
                "WHERE id = ?", (did, TS, F.CUSTOMER_A), "CHECK")


def test_history_requires_known_decision_at_commit(raw) -> None:
    raw.execute("BEGIN")
    insert_address_history(raw, F.CUSTOMER_A, new_uuid())
    with pytest.raises(Exception, match="FOREIGN KEY"):
        raw.execute("COMMIT")
    raw.execute("ROLLBACK")
