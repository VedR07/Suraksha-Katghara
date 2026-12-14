"""Router: every row of the precedence table and the tie-breaks between them."""

from __future__ import annotations

import dataclasses

import pytest

from anglers_guardrail.asec.contracts import load_contracts
from anglers_guardrail.asec.engine import AsecOutcome, EngineResult, ObligationResult
from anglers_guardrail.asec.predicates import PredicateResult
from anglers_guardrail.asec.verify import REASONS, AsecResult
from anglers_guardrail.risk.assessor import RiskAssessment
from anglers_guardrail.router.router import MAX_EVIDENCE_ROUNDS, route
from anglers_guardrail.schemas.decisions import ObligationOutcome, PredicateOutcome, Verdict
from anglers_guardrail.schemas.proposal import ProposalRejected

CONTRACT = load_contracts().get("issue_refund")


def risk(tier: int, effect: str = "write") -> RiskAssessment:
    levels = {0: (0, 0, 0), 1: (1, 1, 1), 2: (2, 1, 1), 3: (1, 1, 2)}[tier]
    return RiskAssessment("issue_refund", effect, *levels, tier, 0, "p" * 64)


def asec(outcome: AsecOutcome, *, missing: tuple[str, ...] = (), failed: str | None = None,
         reason: str | None = None) -> AsecResult:
    decisive = None
    if failed is not None:
        po = (PredicateOutcome.FAIL if outcome is AsecOutcome.FAIL
              else PredicateOutcome.UNDECIDABLE)
        decisive = ObligationResult(0, failed, "exists", ObligationOutcome(po.value), None,
                                    PredicateResult("exists", po, "?", (), "NOT_FOUND"), (), ())
    if outcome is AsecOutcome.ERROR:
        return AsecResult(outcome, reason or "RESOLVER_ERROR", None, None, "boom")
    engine = EngineResult("issue_refund", "h", "2026-06-01T12:00:00Z", outcome, (), missing,
                          decisive)
    return AsecResult(outcome, REASONS[outcome], engine, None)


def go(**kw):
    args = {"rejected": None, "contract": CONTRACT, "risk": risk(1),
            "asec": asec(AsecOutcome.PASS), "prior_evidence_requests": 0}
    args.update(kw)
    return route(**args)


def test_row10_allow() -> None:
    r = go()
    assert (r.verdict, r.reason_code, r.tier) == (Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED", 1)


@pytest.mark.parametrize("code", ["PROPOSAL_MALFORMED", "SCHEMA_INVALID", "UNKNOWN_OPERATION"])
def test_row1_rejected_proposal_blocks(code) -> None:
    r = go(rejected=ProposalRejected(code, "x"), contract=None, risk=None, asec=None)
    assert (r.verdict, r.reason_code, r.tier) == (Verdict.BLOCK, code, None)


def test_row2_no_contract() -> None:
    assert go(contract=None).reason_code == "NO_CONTRACT"


def test_row3_no_policy_entry_blocks_even_a_pass() -> None:
    r = go(risk=None)
    assert (r.verdict, r.reason_code) == (Verdict.BLOCK, "NO_POLICY_ENTRY")


@pytest.mark.parametrize("code", ["RESOLVER_ERROR", "ENGINE_ERROR", "DB_BUSY"])
def test_row4_asec_error(code) -> None:
    r = go(asec=asec(AsecOutcome.ERROR, reason=code))
    assert (r.verdict, r.reason_code, r.tier) == (Verdict.BLOCK, code, 1)


def test_row5_fail() -> None:
    r = go(asec=asec(AsecOutcome.FAIL, failed="order_exists"))
    assert (r.verdict, r.reason_code) == (Verdict.BLOCK, "OBLIGATION_FAILED")
    assert r.reasons["obligation"] == "order_exists"
    assert r.tier == 1  # recorded on a BLOCK too


def test_row6_undecidable() -> None:
    r = go(asec=asec(AsecOutcome.UNDECIDABLE, failed="approval_exists"))
    assert (r.verdict, r.reason_code) == (Verdict.BLOCK, "OBLIGATION_UNDECIDABLE")


def test_fail_with_missing_refs_blocks() -> None:
    r = go(asec=asec(AsecOutcome.FAIL, missing=("approval_id",), failed="order_exists"))
    assert r.verdict is Verdict.BLOCK


@pytest.mark.parametrize(("prior", "verdict", "code"), [
    (0, Verdict.REQUEST_EVIDENCE, "EVIDENCE_REQUIRED"),
    (MAX_EVIDENCE_ROUNDS - 1, Verdict.REQUEST_EVIDENCE, "EVIDENCE_REQUIRED"),
    (MAX_EVIDENCE_ROUNDS, Verdict.BLOCK, "RETRY_BUDGET_EXHAUSTED"),
    (MAX_EVIDENCE_ROUNDS + 5, Verdict.BLOCK, "RETRY_BUDGET_EXHAUSTED"),
    (None, Verdict.BLOCK, "AUDIT_UNAVAILABLE"),
])
def test_rows7_8_missing_refs_and_budget(prior, verdict, code) -> None:
    r = go(asec=asec(AsecOutcome.MISSING_REFS, missing=("approval_id",)),
           prior_evidence_requests=prior)
    assert (r.verdict, r.reason_code) == (verdict, code)
    if verdict is Verdict.REQUEST_EVIDENCE:
        assert r.reasons["missing_refs"] == ["approval_id"]


def test_request_evidence_beats_escalate() -> None:
    r = go(risk=risk(2), asec=asec(AsecOutcome.MISSING_REFS, missing=("approval_id",)))
    assert r.verdict is Verdict.REQUEST_EVIDENCE


@pytest.mark.parametrize("tier", [2, 3])
def test_row9_escalate(tier) -> None:
    r = go(risk=risk(tier))
    assert (r.verdict, r.reason_code, r.tier) == (Verdict.ESCALATE, "REQUIRES_HUMAN_APPROVAL",
                                                   tier)


READ = dataclasses.replace(CONTRACT, effect="read")


def test_row10_allow_read() -> None:
    r = go(contract=READ, risk=risk(0, "read"))
    assert (r.verdict, r.reason_code, r.tier) == (Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED", 0)


def test_block_beats_escalate() -> None:
    assert go(risk=risk(3), asec=asec(AsecOutcome.FAIL, failed="x")).verdict is Verdict.BLOCK


@pytest.mark.parametrize("kw", [
    {"risk": risk(0, "read")},             # a write contract assessed as a read
    {"risk": risk(0)},                     # a write at tier 0
    {"contract": READ},                    # a read contract assessed as a write
    {"contract": READ, "risk": risk(1, "read")},  # a read above tier 0
    {"asec": None},                        # no ASEC result at all
])
def test_row11_router_invariant(kw) -> None:
    r = go(**kw)
    assert (r.verdict, r.reason_code) == (Verdict.BLOCK, "ROUTER_INVARIANT")


def test_unknown_outcome_blocks() -> None:
    weird = AsecResult("SOMETHING_NEW", "X", None, None)  # type: ignore[arg-type]
    assert go(asec=weird).reason_code == "ROUTER_INVARIANT"
