"""verify(): resolve evidence, then evaluate the contract. Returns the AsecResult the router reads.

Error handling (every path ends in a result, never an exception):
  - resolver error (DB error, missing DB, untrusted table) -> ERROR / RESOLVER_ERROR
    (DB_BUSY if the database was locked)
  - any other exception while resolving or evaluating       -> ERROR / RESOLVER_ERROR or
                                                               ENGINE_ERROR
Predicate exceptions never reach here: call_predicate turns them into UNDECIDABLE.

The bundle in an AsecResult holds every evidence row that was read, including rows the
obligations never revealed (e.g. after an unauthorized actor was stopped). It belongs in the
audit row only; the response to the agent must be a redacted view (M4).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from anglers_guardrail.asec.contracts import Contract
from anglers_guardrail.asec.engine import AsecOutcome, EngineResult, evaluate
from anglers_guardrail.asec.predicates import EvalContext
from anglers_guardrail.clock import Clock
from anglers_guardrail.evidence.resolver import ResolverError
from anglers_guardrail.schemas.evidence import EvidenceBundle
from anglers_guardrail.schemas.proposal import Proposal

if TYPE_CHECKING:
    from anglers_guardrail.ports import EvidenceSource

REASONS = {
    AsecOutcome.PASS: "ALL_OBLIGATIONS_PASSED",
    AsecOutcome.FAIL: "OBLIGATION_FAILED",
    AsecOutcome.UNDECIDABLE: "OBLIGATION_UNDECIDABLE",
    AsecOutcome.MISSING_REFS: "EVIDENCE_REQUIRED",
}


@dataclass(frozen=True)
class AsecResult:
    """The one object the router consumes."""

    outcome: AsecOutcome
    reason_code: str  # see REASONS, plus RESOLVER_ERROR and ENGINE_ERROR
    engine: EngineResult | None
    evidence: EvidenceBundle | None
    error: str | None = None


def verify(contract: Contract, proposal: Proposal, *, actor_id: str, source: EvidenceSource,
           clock: Clock, task_id: str | None = None) -> AsecResult:
    try:
        bundle = source.resolve(contract, proposal, actor_id=actor_id, task_id=task_id)
    except ResolverError as exc:
        return AsecResult(AsecOutcome.ERROR, "DB_BUSY" if exc.busy else "RESOLVER_ERROR", None,
                          None, str(exc))
    except Exception as exc:  # a resolver bug must fail closed
        return AsecResult(AsecOutcome.ERROR, "RESOLVER_ERROR", None, None, type(exc).__name__)
    try:
        engine = evaluate(contract, proposal, bundle, EvalContext(clock.now()))
    except Exception as exc:  # an engine bug must fail closed
        return AsecResult(AsecOutcome.ERROR, "ENGINE_ERROR", None, bundle, type(exc).__name__)
    return AsecResult(engine.outcome, REASONS[engine.outcome], engine, bundle)
