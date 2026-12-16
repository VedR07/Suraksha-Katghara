"""Single-use evidence, predicates and invariants come from the domain, and fail closed."""

from __future__ import annotations

from contract_support import REFUND_CONTRACT_TEXT, REGISTRY

from anglers_guardrail.asec.contracts import check_contract
from anglers_guardrail.asec.predicates import EvalContext, call_predicate, unused
from anglers_guardrail.db.connections import schema_catalog
from anglers_guardrail.domain_api import ConsumableSpec, consumed_without_allow, default_domain
from anglers_guardrail.schemas.evidence import EvidenceRecord, EvidenceStatus
from conftest import NOW

# The order `angler integrity` reports in: the core's checks, the one generated from the declared
# consumables, then each pack's own. (M7.6: a deliberate change from the single list the code kept
# before packs existed; only the order of the report changes, never which rows are flagged.)
INVARIANT_ORDER = [
    "EXECUTION_WITHOUT_ALLOW",
    "ALLOW_WITHOUT_ONE_EXECUTION",
    "DECISION_WITHOUT_RUN",
    "DUPLICATE_WITHOUT_DECISION",
    "DUPLICATE_DISAGREES_WITH_DECISION",
    "EVENT_DISAGREES_WITH_RUN",
    "CONSUMED_WITHOUT_ALLOW",
    "APPROVAL_WITHOUT_ONE_REFUND",
    "REFUND_WITHOUT_ALLOW",
    "CHANGE_REQUEST_WITHOUT_ONE_HISTORY",
    "HISTORY_WITHOUT_ALLOW",
    "REVERSAL_WITHOUT_ALLOW",
    "REVERSAL_APPROVAL_WITHOUT_ONE_REVERSAL",
    "REVERT_APPROVAL_WITHOUT_ONE_REVERT",
    "REFUND_STATE_MISMATCH",
    "ADDRESS_POINTER_STALE",
    "REFUND_BALANCE",
    "POSITION_OPEN_TOTALS_MISMATCH",
    "ORDER_WITHOUT_ALLOW",
    "CANCEL_WITHOUT_ALLOW",
    "ORDER_OUTSIDE_MANDATE",
    "POSITION_OUTSIDE_LIMIT",
]
UNDECIDABLE = "UNDECIDABLE"


def approval(table: str = "approvals") -> EvidenceRecord:
    row = {"id": "APR-1", "used": 0, "used_at": None, "used_by_decision_id": None}
    return EvidenceRecord("r", table, EvidenceStatus.FOUND, key="APR-1", row=row)


def test_the_invariant_order_is_pinned() -> None:
    assert [i.name for i in default_domain().invariants] == INVARIANT_ORDER


def test_the_consumed_invariant_is_generated_from_the_declared_consumables() -> None:
    domain = default_domain()
    (generated,) = [i for i in domain.invariants if i.name == "CONSUMED_WITHOUT_ALLOW"]
    assert generated.sql == consumed_without_allow(domain.consumables).sql
    assert ("FROM approvals WHERE used = 1 UNION ALL SELECT id, used_by_decision_id FROM "
            "change_requests WHERE used = 1") in generated.sql
    one = consumed_without_allow({"tickets": ConsumableSpec("tickets")}).sql
    assert "FROM tickets WHERE used = 1" in one and "approvals" not in one


def test_a_scope_column_is_declared_exactly_where_the_schema_has_an_operation_column() -> None:
    # Rule L10 used to look for an `operation` column in the catalog; it now follows the
    # declaration. Both must name the same tables, or a table could slip out of scope checks.
    scoped = {t for t, cols in schema_catalog().tables.items() if "operation" in cols}
    consumables = default_domain().consumables.values()
    assert {c.table for c in consumables if c.scope_column} == scoped
    assert {c.scope_column for c in consumables if c.scope_column} == {"operation"}


def test_the_loader_refuses_single_use_evidence_the_domain_does_not_declare() -> None:
    result = check_contract(REFUND_CONTRACT_TEXT, source="issue_refund.yaml",
                            file_operation="issue_refund", registry=REGISTRY, consumables={})
    assert result.contract is None
    assert {"BAD_CONSUMES", "WRONG_TABLE"} <= {i.code for i in result.errors}


def test_the_loader_requires_a_scope_check_only_where_a_scope_column_is_declared() -> None:
    declared = default_domain().consumables
    unscoped = {t: ConsumableSpec(t) for t in declared}

    def codes(consumables) -> set[str]:
        result = check_contract(REFUND_CONTRACT_TEXT, source="issue_refund.yaml",
                                file_operation="issue_refund", registry=REGISTRY,
                                consumables=consumables)
        return {i.code for i in result.errors}

    assert "APPROVAL_SCOPE" not in codes(declared)
    assert "APPROVAL_SCOPE" not in codes(unscoped)
    # Pin the approval to a column the contract never checks: the scope rule now fires.
    other = {**unscoped, "approvals": ConsumableSpec("approvals", scope_column="order_id")}
    assert "APPROVAL_SCOPE" in codes(other)


def test_unused_fails_closed_when_the_context_declares_nothing_single_use() -> None:
    closed = unused(EvalContext(NOW, consumables={}), record=approval())
    assert (str(closed.outcome), closed.reason_code) == (UNDECIDABLE, "WRONG_TYPE")
    assert str(unused(EvalContext(NOW), record=approval()).outcome) == "PASS"
    assert str(unused(EvalContext(NOW), record=approval("orders")).outcome) == UNDECIDABLE


def test_a_context_without_predicates_makes_every_predicate_unknown() -> None:
    result = call_predicate("exists", EvalContext(NOW, predicates={}), {})
    assert (str(result.outcome), result.reason_code) == (UNDECIDABLE, "UNKNOWN_PREDICATE")
    assert call_predicate("exists", EvalContext(NOW), {}).reason_code == "BAD_ARGUMENTS"
