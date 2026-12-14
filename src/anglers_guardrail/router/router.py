"""Router: AsecResult + risk tier -> verdict and reason code. Pure; first matching row wins.

  1  proposal rejected                      BLOCK  PROPOSAL_MALFORMED | SCHEMA_INVALID |
                                                   UNKNOWN_OPERATION
  2  no contract for the operation          BLOCK  NO_CONTRACT
  3  no policy entry                        BLOCK  NO_POLICY_ENTRY
  4  ASEC error                             BLOCK  RESOLVER_ERROR | ENGINE_ERROR | DB_BUSY
  5  any obligation FAIL                    BLOCK  OBLIGATION_FAILED
  6  any obligation UNDECIDABLE             BLOCK  OBLIGATION_UNDECIDABLE
  7  missing refs, audit trail unreadable   BLOCK  AUDIT_UNAVAILABLE
     missing refs, budget used up           BLOCK  RETRY_BUDGET_EXHAUSTED
  8  missing refs                           REQUEST_EVIDENCE  EVIDENCE_REQUIRED
  9  all PASS, tier >= 2                    ESCALATE  REQUIRES_HUMAN_APPROVAL
 10  all PASS, tier <= 1, write effect      ALLOW  ALL_OBLIGATIONS_PASSED
     all PASS, tier 0, read effect          ALLOW  ALL_OBLIGATIONS_PASSED
 11  anything else                          BLOCK  ROUTER_INVARIANT

Order: BLOCK > REQUEST_EVIDENCE > ESCALATE > ALLOW.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from anglers_guardrail.asec.contracts import Contract
from anglers_guardrail.asec.engine import AsecOutcome
from anglers_guardrail.asec.verify import AsecResult
from anglers_guardrail.risk.assessor import RiskAssessment
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.schemas.proposal import ProposalRejected

MAX_EVIDENCE_ROUNDS = 2  # R3: REQUEST_EVIDENCE rounds per (task_id, op, target_id)


@dataclass(frozen=True)
class Routed:
    verdict: Verdict
    reason_code: str
    tier: int | None
    reasons: dict[str, object] = field(default_factory=dict)


def _decisive(asec: AsecResult) -> dict[str, object]:
    d = asec.engine.decisive if asec.engine is not None else None
    if d is None:
        return {}
    return {"obligation": d.name, "predicate": d.predicate, "reason_code": d.reason_code,
            "detail": None if d.result is None else d.result.detail}


def route(*, rejected: ProposalRejected | None, contract: Contract | None,
          risk: RiskAssessment | None, asec: AsecResult | None,
          prior_evidence_requests: int | None) -> Routed:
    """`prior_evidence_requests` is the number of earlier REQUEST_EVIDENCE decisions for the same
    (task_id, op, target_id), read from the audit trail; None if it could not be read."""
    tier = None if risk is None else risk.tier
    if rejected is not None:
        return Routed(Verdict.BLOCK, rejected.reason_code, None,
                      {"message": rejected.message})
    if contract is None:
        return Routed(Verdict.BLOCK, "NO_CONTRACT", tier)
    if risk is None:
        return Routed(Verdict.BLOCK, "NO_POLICY_ENTRY", tier)
    if asec is None:
        return Routed(Verdict.BLOCK, "ROUTER_INVARIANT", tier, {"detail": "no ASEC result"})
    if asec.outcome is AsecOutcome.ERROR:
        return Routed(Verdict.BLOCK, asec.reason_code, tier, {"error": asec.error})
    if asec.outcome is AsecOutcome.FAIL:
        return Routed(Verdict.BLOCK, "OBLIGATION_FAILED", tier, _decisive(asec))
    if asec.outcome is AsecOutcome.UNDECIDABLE:
        return Routed(Verdict.BLOCK, "OBLIGATION_UNDECIDABLE", tier, _decisive(asec))
    if asec.outcome is AsecOutcome.MISSING_REFS:
        missing = list(asec.engine.missing_refs) if asec.engine else []
        if prior_evidence_requests is None:
            return Routed(Verdict.BLOCK, "AUDIT_UNAVAILABLE", tier, {"missing_refs": missing})
        if prior_evidence_requests >= MAX_EVIDENCE_ROUNDS:
            return Routed(Verdict.BLOCK, "RETRY_BUDGET_EXHAUSTED", tier,
                          {"missing_refs": missing, "prior_rounds": prior_evidence_requests})
        return Routed(Verdict.REQUEST_EVIDENCE, "EVIDENCE_REQUIRED", tier,
                      {"missing_refs": missing, "prior_rounds": prior_evidence_requests})
    if asec.outcome is AsecOutcome.PASS:
        if risk.tier >= 2:
            return Routed(Verdict.ESCALATE, "REQUIRES_HUMAN_APPROVAL", tier)
        if contract.effect == "write" and risk.effect == "write" and risk.tier >= 1:
            return Routed(Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED", tier)
        if contract.effect == "read" and risk.effect == "read" and risk.tier == 0:
            return Routed(Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED", tier)
    return Routed(Verdict.BLOCK, "ROUTER_INVARIANT", tier,
                  {"detail": f"outcome {asec.outcome} effect {contract.effect} tier {tier}"})
