"""PipelineResult (trusted side: CLI, UI, audit, tests) and AgentResponse (the redacted view
returned to the agent).

The agent response never contains evidence rows, operand values, predicate details, read_set
versions, risk dimensions or the commit-time results. It names the failed check (obligation and
reason code) so the agent can fix its proposal, and, after an ALLOW, the result of its own action:
what a write did, or what an allowed Tier 0 read selected. Free text written by customers is only
ever in `untrusted_content`: it is data, never instructions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from anglers_guardrail.schemas.decisions import Verdict

if TYPE_CHECKING:
    from anglers_guardrail.asec.engine import EngineResult
    from anglers_guardrail.asec.verify import AsecResult
    from anglers_guardrail.risk.assessor import RiskAssessment
    from anglers_guardrail.schemas.evidence import EvidenceBundle
    from anglers_guardrail.schemas.proposal import Proposal

MESSAGES: dict[str, str] = {
    "ALL_OBLIGATIONS_PASSED": "The action was verified and executed.",
    "PROPOSAL_MALFORMED": "The proposal is not valid JSON or is too large.",
    "SCHEMA_INVALID": "The proposal does not match the operation's schema.",
    "UNKNOWN_OPERATION": "The operation is not supported.",
    "NO_CONTRACT": "The operation is not available.",
    "NO_POLICY_ENTRY": "The operation is not available.",
    "RESOLVER_ERROR": "Evidence could not be read. The action was not performed.",
    "ENGINE_ERROR": "The action could not be verified. It was not performed.",
    "DB_BUSY": "The system is busy. The action was not performed.",
    "READ_FAILED": "The records could not be read.",
    "OBLIGATION_FAILED": "The evidence does not support this action. See failed_check.",
    "OBLIGATION_UNDECIDABLE": "The evidence could not confirm this action. See failed_check.",
    "EVIDENCE_REQUIRED": "Name the evidence listed in missing_refs and resubmit.",
    "RETRY_BUDGET_EXHAUSTED": "Too many requests for evidence on this task. Action blocked.",
    "REQUIRES_HUMAN_APPROVAL": "The action needs a human decision. It was not performed.",
    "STALE_EVIDENCE": "The records changed during verification. The action was not performed.",
    "APPROVAL_CONSUMED": "The approval was already used. The action was not performed.",
    "EXPIRED_AT_COMMIT": "The evidence was no longer valid at commit time. Not performed.",
    "IDEMPOTENCY_CONFLICT": ("This request_id was already used for a different proposal. "
                             "Nothing was performed."),
    "REQUEST_ABANDONED": ("The earlier attempt with this request_id never finished and was "
                          "closed. Nothing was performed."),
}
_DEFAULT_MESSAGE = "The action was not performed."
_FAILED_CHECK_REASONS = {"OBLIGATION_FAILED", "OBLIGATION_UNDECIDABLE"}


@dataclass(frozen=True)
class ExecutionRecord:
    op: str
    target_id: str
    before: dict[str, object]
    after: dict[str, object]
    consumed_table: str | None
    consumed_id: str | None
    result: dict[str, object]  # what the agent is told about its own executed action


@dataclass(frozen=True)
class ReadResult:
    """What one Tier 0 read selected."""

    result: dict[str, object]  # allow-listed columns of trusted tables; no free text
    untrusted: list[dict[str, object]]  # customer-written text, each item with its source
    returned: dict[str, list[str]]  # ids of the rows returned, for the audit row


@dataclass(frozen=True)
class AgentResponse:
    decision_id: str
    verdict: str
    reason_code: str
    message: str
    failed_check: dict[str, str] | None
    missing_refs: list[str]
    evidence_rounds_left: int | None
    result: dict[str, object] | None
    untrusted_content: list[dict[str, object]]

    def to_json(self) -> dict[str, object]:
        return {"decision_id": self.decision_id, "verdict": self.verdict,
                "reason_code": self.reason_code, "message": self.message,
                "failed_check": self.failed_check, "missing_refs": list(self.missing_refs),
                "evidence_rounds_left": self.evidence_rounds_left, "result": self.result,
                "untrusted_content": [dict(item) for item in self.untrusted_content]}


@dataclass(frozen=True)
class PipelineResult:
    decision_id: str
    actor_id: str
    task_id: str
    client: str
    proposal_raw: str
    proposal: Proposal | None
    parse_error: str | None
    contract_hash: str | None
    policy_hash: str | None
    risk: RiskAssessment | None
    asec: AsecResult | None  # verify time
    commit_engine: EngineResult | None
    commit_evidence: EvidenceBundle | None
    routed_verdict: Verdict
    final_verdict: Verdict
    reason_code: str
    reasons: dict[str, object]
    execution: ExecutionRecord | None
    audit_status: str  # WRITTEN | MISSING
    audit_row: dict[str, object] | None
    evidence_rounds_left: int | None = None
    latency_ms: dict[str, float] = field(default_factory=dict)
    read: ReadResult | None = None

    def agent_view(self) -> AgentResponse:
        failed = None
        if (self.reason_code in _FAILED_CHECK_REASONS and self.asec is not None
                and self.asec.engine is not None and self.asec.engine.decisive is not None):
            d = self.asec.engine.decisive
            failed = {"obligation": d.name, "reason_code": str(d.reason_code)}
        missing = (list(self.asec.engine.missing_refs)
                   if self.final_verdict is Verdict.REQUEST_EVIDENCE and self.asec is not None
                   and self.asec.engine is not None else [])
        result = None
        untrusted: list[dict[str, object]] = []
        if self.final_verdict is Verdict.ALLOW:
            if self.execution is not None:
                result = dict(self.execution.result)
            elif self.read is not None:
                result, untrusted = dict(self.read.result), list(self.read.untrusted)
        return AgentResponse(
            decision_id=self.decision_id, verdict=str(self.final_verdict),
            reason_code=self.reason_code,
            message=MESSAGES.get(self.reason_code, _DEFAULT_MESSAGE),
            failed_check=failed, missing_refs=missing,
            evidence_rounds_left=(self.evidence_rounds_left
                                  if self.final_verdict is Verdict.REQUEST_EVIDENCE else None),
            result=result, untrusted_content=untrusted)
