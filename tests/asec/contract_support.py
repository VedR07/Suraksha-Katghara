"""Test support: the shipped contract texts and helpers that run proposals through the real
resolver and engine (`verify`)."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from anglers_guardrail.asec import predicates
from anglers_guardrail.asec.contracts import Contract, load_contract_text
from anglers_guardrail.asec.engine import AsecOutcome
from anglers_guardrail.asec.verify import AsecResult, verify
from anglers_guardrail.clock import Clock, FixedClock
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.domains.ecommerce.ops import OPERATIONS, AddressParams
from anglers_guardrail.evidence.resolver import SqliteEvidenceSource
from anglers_guardrail.schemas.decisions import ObligationOutcome, SkipReason
from anglers_guardrail.schemas.proposal import parse_proposal
from conftest import NOW

__all__ = ["ADDRESS_CONTRACT_TEXT", "REFUND_CONTRACT_TEXT", "REGISTRY", "AddressParams",
           "assert_blocked_by", "assert_passes", "describe", "load", "outcomes",
           "replace_predicate", "run"]

CONTRACTS = (Path(__file__).parents[2] / "src" / "anglers_guardrail" / "domains" / "ecommerce"
             / "contracts")
REGISTRY = dict(OPERATIONS)
REFUND_CONTRACT_TEXT = (CONTRACTS / "issue_refund.yaml").read_text("utf-8")
ADDRESS_CONTRACT_TEXT = (CONTRACTS / "update_customer_address.yaml").read_text("utf-8")


def replace_predicate(monkeypatch, name: str, func) -> None:
    """Run `func` in place of predicate `name`, in the domain the engine reads its predicates
    from (the merged domain is read-only, so the domain itself is swapped)."""
    domain = default_domain()
    patched = dataclasses.replace(domain, predicates={
        **domain.predicates, name: dataclasses.replace(domain.predicates[name], func=func)})
    monkeypatch.setattr(predicates, "default_domain", lambda: patched)


def load(text: str, op: str, *, core_rules_version: int = 1) -> Contract:
    """Compile contract text. These tests are about what the contract files say, so they use core
    rules version 1 (no injected task-scope obligations) unless a test asks for the current ones;
    the scope rules are tested in tests/asec/test_task_scope_rules.py."""
    return load_contract_text(text, source=f"{op}.yaml", file_operation=op, registry=REGISTRY,
                              core_rules_version=core_rules_version)


def run(contract: Contract, proposal: dict, actor: str, db: Path,
        clock: Clock | None = None) -> AsecResult:
    """Parse a proposal dict and verify it with the real resolver and engine."""
    parsed = parse_proposal(json.dumps(proposal), registry=REGISTRY)
    return verify(contract, parsed, actor_id=actor, source=SqliteEvidenceSource(db),
                  clock=clock or FixedClock(NOW))


def assert_passes(result: AsecResult) -> None:
    assert result.outcome is AsecOutcome.PASS, describe(result)
    assert result.reason_code == "ALL_OBLIGATIONS_PASSED"
    assert all(o.outcome is ObligationOutcome.PASS for o in result.engine.obligations)


def assert_blocked_by(result: AsecResult, obligation: str, reason: str | None) -> None:
    """FAIL decided by exactly `obligation`: everything before it passed, everything after it
    was skipped (X2)."""
    assert result.outcome is AsecOutcome.FAIL, describe(result)
    assert result.reason_code == "OBLIGATION_FAILED"
    decisive = result.engine.decisive
    assert (decisive.name, decisive.reason_code) == (obligation, reason), describe(result)
    for o in result.engine.obligations:
        if o.index < decisive.index:
            assert o.outcome is ObligationOutcome.PASS, (o.name, describe(result))
        elif o.index > decisive.index:
            assert (o.outcome, o.skip_reason) == (ObligationOutcome.SKIPPED,
                                                  SkipReason.AFTER_FAIL), o.name


def outcomes(result: AsecResult) -> dict[str, str]:
    """Obligation name -> outcome (with the skip reason or predicate reason code)."""
    out = {}
    for o in result.engine.obligations:
        extra = o.skip_reason if o.skip_reason else o.reason_code
        out[o.name] = f"{o.outcome}" + (f":{extra}" if extra else "")
    return out


def describe(result: AsecResult) -> str:
    if result.engine is None:
        return f"{result.outcome} {result.reason_code} {result.error}"
    return f"{result.outcome} {outcomes(result)}"
