"""Idempotency (M7.5): what a repeated request gets back.

A request_id is made by the agent, one per logical action. The first run to claim it owns it (a
unique index on pipeline_runs); a repeat of the same request is answered from that run's audit
row and never reaches the pipeline. This module holds the two pure parts: the digest that says
whether a repeat carries the same proposal, and the rebuilt answer.

The answer is rebuilt from the decision row and, for an executed write, the execution row. The
executed result comes from the same builders the executors use (controller/executors.RESULTS),
applied to the stored `after` values, so the answer to a repeat cannot differ from the original.
Customer text is not in the audit trail (docs/security-model.md), so an allowed read cannot be
rebuilt: a repeat of one is run again as a new audited run.

Nothing here is evidence. A stored answer only repeats a decision that was already made; it
never turns a refusal into an ALLOW.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass

from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.router.router import MAX_EVIDENCE_ROUNDS
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.schemas.result import MESSAGES, AgentResponse

REQUEST_ID_RE = re.compile(r"[0-9a-f]{32}")

# Reason codes and states of M7.5.
IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
REQUEST_ABANDONED = "REQUEST_ABANDONED"
REQUEST_IN_PROGRESS = "REQUEST_IN_PROGRESS"
UNKNOWN, IN_PROGRESS, DECIDED = "UNKNOWN", "IN_PROGRESS", "DECIDED"
DUPLICATE_RETURNED, STATUS_QUERY = "DUPLICATE_RETURNED", "STATUS_QUERY"

_FAILED_CHECK_REASONS = {"OBLIGATION_FAILED", "OBLIGATION_UNDECIDABLE"}
_DEFAULT_MESSAGE = "The action was not performed."


def request_digest(raw: str | bytes) -> str:
    """SHA-256 of the exact proposal text, as received. Two proposals are the same request only
    if every byte is the same."""
    data = raw if isinstance(raw, bytes) else raw.encode("utf-8", errors="surrogatepass")
    return hashlib.sha256(data).hexdigest()


class NotRebuildable(Exception):
    """The decision is an allowed read: what it returned is not kept in the audit trail."""


def rebuild_response(row: Mapping[str, object]) -> AgentResponse:
    """The AgentResponse the original run returned, from `read_audit_row`'s
    {"run", "decision", "execution"}. The run must have a decision."""
    decision, execution = row["decision"], row["execution"]
    verdict, reason = decision["final_verdict"], decision["reason_code"]
    reasons = decision["reasons_json"]
    failed = None
    if reason in _FAILED_CHECK_REASONS and "obligation" in reasons:
        failed = {"obligation": reasons["obligation"], "reason_code": str(reasons["reason_code"])}
    evidence_request = verdict == Verdict.REQUEST_EVIDENCE
    rounds_left = None
    if evidence_request and "prior_rounds" in reasons:
        rounds_left = MAX_EVIDENCE_ROUNDS - reasons["prior_rounds"] - 1
    result = None
    if verdict == Verdict.ALLOW:
        if execution is None:
            raise NotRebuildable(decision["decision_id"])
        build_result = default_domain().results[execution["op"]]
        result = dict(build_result(execution["target_id"], execution["after_json"],
                                   execution["consumed_id"]))
    return AgentResponse(
        decision_id=decision["decision_id"], verdict=verdict, reason_code=reason,
        message=MESSAGES.get(reason, _DEFAULT_MESSAGE), failed_check=failed,
        missing_refs=list(decision["missing_refs_json"]) if evidence_request else [],
        evidence_rounds_left=rounds_left, result=result, untrusted_content=[])


@dataclass(frozen=True)
class StoredResult:
    """The answer to a repeated request. `response` is None while the original is still in
    progress."""

    decision_id: str
    response: AgentResponse | None

    @property
    def in_progress(self) -> bool:
        return self.response is None

    def agent_view(self) -> AgentResponse:
        if self.response is None:
            raise ValueError("the request is still in progress")
        return self.response


@dataclass(frozen=True)
class RequestStatus:
    state: str  # UNKNOWN | IN_PROGRESS | DECIDED
    response: AgentResponse | None = None  # DECIDED, and not an allowed read
