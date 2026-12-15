"""M7.7: an approval can name an exact amount, and an old contract text still replays.

Behaviour under test: the e-commerce predicate within_approved_amount and the issue_refund
contract that uses it; the migration that adds approvals.amount_mode; the archive of earlier
contract texts that replay resolves by the stored hash.
"""

from __future__ import annotations

import hashlib
from importlib.resources import files

import pytest
from pipeline_support import add_approval, refund

from anglers_guardrail.asec.contracts import ContractSet, check_contract, load_contracts
from anglers_guardrail.asec.predicates import FAIL, PASS, UNDECIDABLE, EvalContext, Operand
from anglers_guardrail.audit.replay import NOT_REPLAYABLE, REPRODUCED, replay
from anglers_guardrail.domains.ecommerce.predicates import within_approved_amount
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from conftest import NOW


def go_refund(pipeline, raw_proposal):
    return pipeline.submit(raw_proposal, actor_id=F.AGENT, task_id="t1")


def call(amount, limit, mode):
    return within_approved_amount(EvalContext(NOW), amount=Operand("params.amount_minor", amount),
                                  limit=Operand("approval.max_amount_minor", limit),
                                  mode=Operand("approval.amount_mode", mode))


def exact_approval(raw, amount: int, *, order: str = F.ORDER_A) -> str:
    approval_id = add_approval(raw, order, amount)
    raw.execute("UPDATE approvals SET amount_mode = 'exact', version = version + 1 WHERE id = ?",
                (approval_id,))
    return approval_id


# ── the predicate ───────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize(("amount", "limit", "mode", "outcome", "reason"), [
    (500_000, 500_000, "max", PASS, None),
    (499_999, 500_000, "max", PASS, None),
    (500_001, 500_000, "max", FAIL, "EXCEEDS_LIMIT"),
    (0, 500_000, "max", FAIL, "NON_POSITIVE"),
    (-5, 500_000, "max", FAIL, "NON_POSITIVE"),
    (500_000, 500_000, "exact", PASS, None),
    (499_999, 500_000, "exact", FAIL, "NOT_THE_APPROVED_AMOUNT"),
    (500_001, 500_000, "exact", FAIL, "NOT_THE_APPROVED_AMOUNT"),
    (0, 500_000, "exact", FAIL, "NON_POSITIVE"),
    (500_000, 500_000, "EXACT", UNDECIDABLE, "UNKNOWN_AMOUNT_MODE"),
    (500_000, 500_000, "", UNDECIDABLE, "UNKNOWN_AMOUNT_MODE"),
    (500_000, 500_000, "approx", UNDECIDABLE, "UNKNOWN_AMOUNT_MODE"),
    (500_000, 500_000, None, UNDECIDABLE, "MISSING_VALUE"),
    (500_000, 500_000, 1, UNDECIDABLE, "WRONG_TYPE"),
    (500_000, None, "max", UNDECIDABLE, "MISSING_VALUE"),
    ("500000", 500_000, "max", UNDECIDABLE, "WRONG_TYPE"),
    (True, 1, "exact", UNDECIDABLE, "WRONG_TYPE"),
    (500_000, 0, "max", UNDECIDABLE, "INCONSISTENT_EVIDENCE"),
])
def test_the_amount_rule(amount, limit, mode, outcome, reason) -> None:
    result = call(amount, limit, mode)
    assert (result.outcome, result.reason_code) == (outcome, reason)


# ── through the pipeline ────────────────────────────────────────────────────────────────────

def test_existing_approvals_default_to_an_upper_bound(raw) -> None:
    modes = raw.execute("SELECT DISTINCT amount_mode FROM approvals").fetchall()
    assert modes == [("max",)]


def test_the_database_refuses_an_unknown_mode(raw) -> None:
    approval_id = add_approval(raw)
    with pytest.raises(Exception, match="CHECK"):
        raw.execute("UPDATE approvals SET amount_mode = 'about', version = version + 1"
                    " WHERE id = ?", (approval_id,))


def test_an_exact_approval_allows_only_its_amount(db, clock, raw) -> None:
    ok = exact_approval(raw, 120_000)
    r = go_refund(Pipeline(db, clock=clock), refund(amount=120_000, approval=ok))
    assert r.final_verdict is Verdict.ALLOW


@pytest.mark.parametrize("amount", [119_999, 1, 120_001])
def test_an_exact_approval_refuses_any_other_amount(db, clock, raw, amount) -> None:
    approval_id = exact_approval(raw, 120_000)
    r = go_refund(Pipeline(db, clock=clock), refund(amount=amount, approval=approval_id))
    assert r.final_verdict is Verdict.BLOCK
    assert r.reasons["obligation"] == "amount_within_approval"
    assert r.reasons["reason_code"] in {"NOT_THE_APPROVED_AMOUNT", "EXCEEDS_LIMIT"}
    assert raw.execute("SELECT used FROM approvals WHERE id = ?", (approval_id,)).fetchone() == (0,)


def test_a_max_approval_still_allows_less(db, clock, raw) -> None:
    approval_id = add_approval(raw, max_amount=500_000)
    r = go_refund(Pipeline(db, clock=clock), refund(amount=100_000, approval=approval_id))
    assert r.final_verdict is Verdict.ALLOW


# ── the archive of old contract texts ───────────────────────────────────────────────────────

def _history():
    return files("anglers_guardrail.domains.ecommerce.contract_history")


def _archived_texts() -> dict[str, str]:
    return {e.name: e.read_bytes().decode("utf-8") for e in _history().iterdir()
            if e.name.endswith(".yaml")}


def test_every_archived_text_is_named_by_its_own_hash() -> None:
    texts = _archived_texts()
    assert texts
    for name, text in texts.items():
        op, digest, _ = name.split(".")
        assert hashlib.sha256(text.replace("\r\n", "\n").encode()).hexdigest() == digest
        assert check_contract(text, source=name, file_operation=op).contract is not None


def test_the_archive_holds_the_text_before_this_change() -> None:
    current = load_contracts()
    old = [c for c in current.archived.values() if c.operation == "issue_refund"]
    assert len(old) == 1
    assert old[0].contract_hash != current.get("issue_refund").contract_hash
    assert "within_approved_amount" not in {o.predicate for o in old[0].obligations}
    now = current.get("issue_refund")
    assert "within_approved_amount" in {o.predicate for o in now.obligations}


def test_a_decision_made_under_the_old_text_replays_under_it(db, clock, raw) -> None:
    current = load_contracts()
    old = next(c for c in current.archived.values() if c.operation == "issue_refund")
    pipeline = Pipeline(db, clock=clock, contracts=ContractSet(
        {**current.contracts, "issue_refund": old}, current.errors))
    r = go_refund(pipeline, refund(amount=100_000))
    assert r.final_verdict is Verdict.ALLOW
    stored = raw.execute("SELECT contract_hash FROM decisions WHERE decision_id = ?",
                         (r.decision_id,)).fetchone()[0]
    assert stored == old.contract_hash != current.get("issue_refund").contract_hash
    assert replay(db, r.decision_id).status == REPRODUCED


def test_a_text_that_is_not_in_the_archive_is_not_replayed_under_the_current_one(
        db, clock, raw) -> None:
    current = load_contracts()
    old = next(c for c in current.archived.values() if c.operation == "issue_refund")
    pipeline = Pipeline(db, clock=clock, contracts=ContractSet(
        {**current.contracts, "issue_refund": old}, current.errors))
    r = go_refund(pipeline, refund(amount=100_000))
    no_archive = ContractSet(current.contracts, current.errors)  # the archive is not consulted
    report = replay(db, r.decision_id, contracts=no_archive)
    assert report.status == NOT_REPLAYABLE
    assert "CONTRACT_CHANGED" in report.notes[0]
