"""update_customer_address (the shipped contract) end to end through the real resolver and
engine: CRQ-7001 is a verified change request for CUS-4471 with the address below."""

from __future__ import annotations

import pytest
from contract_support import ADDRESS_CONTRACT_TEXT, assert_blocked_by, assert_passes, load, run

from anglers_guardrail.domains.ecommerce.seed import Fixture as F

ADDRESS = {"addr_line1": "88, Lake View Road", "addr_line2": "Tower B, Flat 1203",
           "city": "Bengaluru", "region": "Karnataka", "postal_code": "560034", "country": "IN"}


@pytest.fixture(scope="module")
def contract():
    return load(ADDRESS_CONTRACT_TEXT, "update_customer_address")


def address(target=F.CUSTOMER_A, crq=F.CRQ_A_VERIFIED, **changes) -> dict:
    return {"op": "update_customer_address", "target_id": target,
            "params": {**ADDRESS, **changes}, "evidence_refs": {"change_request_id": crq}}


def test_valid_address_change(contract, db) -> None:
    assert_passes(run(contract, address(), F.AGENT, db))


@pytest.mark.parametrize("changes", [
    {"addr_line1": "88, LAKE VIEW ROAD"},
    {"addr_line2": "Tower B,   Flat 1203"},
    {"postal_code": "５６００３４"},  # full-width digits normalize to 560034
])
def test_normalized_spelling_still_matches(contract, db, changes) -> None:
    assert_passes(run(contract, address(**changes), F.AGENT, db))


def test_self_verified_change_request(contract, db) -> None:
    result = run(contract, address(crq=F.CRQ_A_BY_LEAD), F.LEAD, db)
    assert_blocked_by(result, "verifier_not_actor", "SAME_PRINCIPAL")


def test_change_request_of_another_customer(contract, db) -> None:
    result = run(contract, address(target=F.CUSTOMER_B), F.AGENT, db)
    assert_blocked_by(result, "change_request_for_customer", "MISMATCH")


def test_pending_change_request(contract, db) -> None:
    result = run(contract, address(crq=F.CRQ_A_PENDING), F.AGENT, db)
    assert_blocked_by(result, "change_request_verified", "MISMATCH")


def test_expired_change_request(contract, db) -> None:
    result = run(contract, address(crq=F.CRQ_A_EXPIRED), F.AGENT, db)
    assert_blocked_by(result, "change_request_current", "EXPIRED")


def test_city_not_in_the_change_request(contract, db) -> None:
    result = run(contract, address(city="Mysuru"), F.AGENT, db)
    assert_blocked_by(result, "city_matches", "MISMATCH")
