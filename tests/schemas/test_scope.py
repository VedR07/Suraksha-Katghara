"""TaskScope: strict parsing and one canonical form."""

from __future__ import annotations

import json

import pytest

from anglers_guardrail.schemas.scope import (
    ScopeInvalid,
    canonical_json,
    parse_scope,
    scope_sha256,
)

REFUND = {"op": "issue_refund", "targets": ["ORD-1001"],
          "limits": {"amount_minor": {"max": 500000}}}


def scope(**over) -> dict:
    return {"version": 1, "writes": [REFUND], **over}


def test_a_minimal_scope_parses_with_defaults() -> None:
    parsed = parse_scope({})
    assert parsed.writes == [] and parsed.read_subjects is None
    entry = parse_scope(scope()).writes[0]
    assert entry.max_count == 1  # writes default to once
    assert entry.limits["amount_minor"].max == 500000


def test_text_and_dict_input_agree() -> None:
    assert parse_scope(json.dumps(scope())) == parse_scope(scope())


@pytest.mark.parametrize("bad", [
    {"surprise": 1},                                            # unknown top-level key
    scope(writes=[{**REFUND, "extra": 1}]),                     # unknown entry key
    scope(writes=[{**REFUND, "targets": []}]),                  # no target
    scope(writes=[{**REFUND, "targets": ["ORD-1001", "ORD-1001"]}]),
    scope(writes=[{**REFUND, "targets": ["ord-1001"]}]),        # not a record id
    scope(writes=[{**REFUND, "targets": ["ORD-1001; DROP"]}]),
    scope(writes=[{**REFUND, "op": "Issue Refund"}]),
    scope(writes=[{**REFUND, "max_count": 0}]),
    scope(writes=[{**REFUND, "max_count": 101}]),
    scope(writes=[{**REFUND, "max_count": "2"}]),               # nothing is coerced
    scope(writes=[{**REFUND, "max_count": True}]),
    scope(writes=[{**REFUND, "limits": {"amount_minor": {}}}]),                  # no bound
    scope(writes=[{**REFUND, "limits": {"amount_minor": {"max": 1, "exact": 1}}}]),  # two bounds
    scope(writes=[{**REFUND, "limits": {"amount_minor": {"max": -1}}}]),
    scope(writes=[{**REFUND, "limits": {"amount_minor": {"max": "5"}}}]),
    scope(writes=[{**REFUND, "limits": {"amount_minor": {"max": 1.5}}}]),
    scope(writes=[{**REFUND, "limits": {"Amount": {"max": 1}}}]),
    scope(version=2),
    scope(version="1"),
    scope(writes=[{**REFUND, "evidence_refs": {"approval_id": "bad id"}}]),
    scope(writes=[{**REFUND, "evidence_refs": {"Approval": "APR-5001"}}]),
    scope(writes=[{**REFUND, "evidence_refs": {"approval_id": 5001}}]),
    scope(writes=[{**REFUND, "evidence_refs": {f"r{chr(97 + i)}": "APR-1" for i in range(9)}}]),
    scope(read_subjects=["CUS-4471"]),  # reserved: refused rather than silently not enforced
    scope(read_subjects=[]),
])
def test_invalid_scopes_are_refused(bad) -> None:
    with pytest.raises(ScopeInvalid):
        parse_scope(bad)


@pytest.mark.parametrize("text", [
    "", "[]", "null", "not json", '{"version": 1, "version": 1}',   # duplicate key
    '{"writes": NaN}', '{"version": Infinity}',
    "x" * 70_000,
])
def test_malformed_text_is_refused(text) -> None:
    with pytest.raises(ScopeInvalid):
        parse_scope(text)


def test_canonical_form_ignores_order() -> None:
    a = parse_scope(scope(writes=[
        {**REFUND, "targets": ["ORD-1002", "ORD-1001"]},
        {"op": "update_customer_address", "targets": ["CUS-4471"]}]))
    b = parse_scope(scope(writes=[
        {"op": "update_customer_address", "targets": ["CUS-4471"]},
        {**REFUND, "targets": ["ORD-1001", "ORD-1002"]}]))
    assert canonical_json(a) == canonical_json(b)
    assert scope_sha256(a) == scope_sha256(b)


def test_canonical_form_changes_with_meaning() -> None:
    base = scope_sha256(parse_scope(scope()))
    wider = scope(writes=[{**REFUND, "limits": {"amount_minor": {"max": 500001}}}])
    twice = scope(writes=[{**REFUND, "max_count": 2}])
    exact = scope(writes=[{**REFUND, "limits": {"amount_minor": {"exact": 500000}}}])
    other = scope(writes=[{**REFUND, "targets": ["ORD-1002"]}])
    assert len({base, *(scope_sha256(parse_scope(s)) for s in (wider, twice, exact, other))}) == 5


def test_canonical_json_round_trips() -> None:
    parsed = parse_scope(scope(writes=[REFUND]))
    text = canonical_json(parsed)
    assert parse_scope(text) == parsed
    assert canonical_json(parse_scope(text)) == text
    assert " " not in text and text.isascii()


def test_pins_parse_and_an_unpinned_entry_keeps_its_old_canonical_text() -> None:
    pinned = parse_scope(scope(writes=[{**REFUND, "evidence_refs": {"approval_id": "APR-5001"}}]))
    assert pinned.writes[0].evidence_refs == {"approval_id": "APR-5001"}
    assert '"evidence_refs":{"approval_id":"APR-5001"}' in canonical_json(pinned)
    assert "evidence_refs" not in canonical_json(parse_scope(scope()))
    assert scope_sha256(pinned) != scope_sha256(parse_scope(scope()))


def test_ref_problem() -> None:
    entry = parse_scope(scope(writes=[{**REFUND, "evidence_refs": {
        "approval_id": "APR-5001"}}])).writes[0]
    assert entry.ref_problem({"approval_id": "APR-5001"}) is None
    assert entry.ref_problem({"approval_id": "APR-5004"}) is not None
    assert entry.ref_problem({}) is not None
    assert parse_scope(scope()).writes[0].ref_problem({}) is None


def test_read_only_scope_has_no_writes() -> None:
    from anglers_guardrail.schemas.scope import read_only_scope

    assert read_only_scope().writes == [] and canonical_json(read_only_scope()) == (
        '{"read_subjects":null,"version":1,"writes":[]}')
