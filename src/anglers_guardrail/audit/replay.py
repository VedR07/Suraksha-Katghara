"""replay <decision_id>: re-derive a stored decision from the audit row alone.

Reads the run and decision on `audit_read_conn` (never the business tables, never the clock),
then re-runs parsing, the risk assessor, the engine on the stored verify-time evidence at its
stored evaluation time, and the router. For a routed ALLOW with commit-time evidence it also
re-runs the commit-time engine and the commit decision (controller/recheck.py). Outcomes that
depend on the environment rather than the data (DB_BUSY, COMMIT_FAILED, crashes...) are
reported as environmental.

Status: REPRODUCED (exit 0), MISMATCH (exit 1), NOT_REPLAYABLE (exit 2: no such decision, lossy
raw proposal, or the contract or policy changed since the decision).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from anglers_guardrail.asec.contracts import ContractSet, load_contracts
from anglers_guardrail.asec.engine import AsecOutcome, evaluate
from anglers_guardrail.asec.predicates import EvalContext
from anglers_guardrail.asec.verify import REASONS, AsecResult
from anglers_guardrail.audit.reader import AuditUnavailable, executions_for_entry, read_audit_row
from anglers_guardrail.clock import from_ts
from anglers_guardrail.controller.recheck import recheck
from anglers_guardrail.controller.scope_count import COUNT_REASON, matching_entries, scope_of
from anglers_guardrail.core_rules import check_version
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.idempotency import IDEMPOTENCY_CONFLICT, REQUEST_ABANDONED, request_digest
from anglers_guardrail.risk.assessor import RiskPolicy, assess, load_policy
from anglers_guardrail.router.router import route
from anglers_guardrail.schemas.evidence import EvidenceBundle
from anglers_guardrail.schemas.operations import OpSpec
from anglers_guardrail.schemas.proposal import ProposalRejected, parse_proposal
from anglers_guardrail.service.protocol import BOUNDARY_REASONS, Violation, parse_request

REPRODUCED, MISMATCH, NOT_REPLAYABLE = "REPRODUCED", "MISMATCH", "NOT_REPLAYABLE"
DATA_DERIVED_FINALS = {"ALL_OBLIGATIONS_PASSED", "STALE_EVIDENCE", "APPROVAL_CONSUMED",
                       "EXPIRED_AT_COMMIT"}


@dataclass
class ReplayReport:
    decision_id: str
    status: str = REPRODUCED
    checks: list[tuple[str, object, object, bool]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def check(self, name: str, stored: object, replayed: object) -> None:
        ok = stored == replayed
        self.checks.append((name, stored, replayed, ok))
        if not ok and self.status == REPRODUCED:
            self.status = MISMATCH

    def stop(self, note: str) -> ReplayReport:
        self.status = NOT_REPLAYABLE
        self.notes.append(note)
        return self

    @property
    def exit_code(self) -> int:
        return {REPRODUCED: 0, MISMATCH: 1, NOT_REPLAYABLE: 2}[self.status]


def _check_count(report: ReplayReport, db_path: str | Path, run: dict, dec: dict, proposal,
                 current: EvidenceBundle) -> None:
    """A rollback for max_count rests on the audit trail, not on the evidence alone: the entry
    and its max_count must be what the stored scope says, the stored count must have used the
    entry up, and the trail today must still show at least that many executions."""
    detail = dec["reasons_json"].get("rollback") or {}
    scope = scope_of(current)
    entries = [] if scope is None else matching_entries(scope, proposal)
    if not entries:
        report.check("scope_entry", "a matching entry", "none")
        return
    best = max(range(len(entries)), key=lambda i: (entries[i].max_count, -i))
    entry = entries[best]
    report.check("scope_count_entry", [detail.get("op"), detail.get("targets"),
                                       detail.get("max_count")],
                 [entry.op, sorted(entry.targets), entry.max_count])
    executed = detail.get("executed")
    report.check("scope_count_used_up", True, isinstance(executed, int)
                 and executed >= entry.max_count)
    try:
        now = executions_for_entry(db_path, task_id=run["task_id"], op=entry.op,
                                   targets=list(entry.targets))
    except AuditUnavailable:
        report.notes.append("the execution count could not be re-read: environmental")
        return
    report.check("scope_count_not_lower", True, isinstance(executed, int) and now >= executed)


def replay(db_path: str | Path, decision_id: str, *, contracts: ContractSet | None = None,
           policy: RiskPolicy | None = None,
           registry: Mapping[str, OpSpec] | None = None) -> ReplayReport:
    report = ReplayReport(decision_id)
    registry = default_domain().operations if registry is None else registry
    policy = load_policy() if policy is None else policy
    row = read_audit_row(db_path, decision_id)
    if row is None or row["decision"] is None:
        return report.stop("no decision with this id")
    run, dec = row["run"], row["decision"]
    # A decision is replayed under the core rules it was made under: a version-1 decision has no
    # task-scope obligations, a version-2 one has them (and its stored evidence holds the scope).
    try:
        check_version(dec["core_rules_version"])
    except ValueError:
        return report.stop(f"unknown core rules version {dec['core_rules_version']!r}")
    contracts = (load_contracts(registry=registry, core_rules_version=dec["core_rules_version"])
                 if contracts is None else contracts)
    reasons = dec["reasons_json"]
    if reasons.get("raw_lossy"):
        return report.stop("the stored proposal is not the exact input (lossy)")

    if dec["reason_code"] in BOUNDARY_REASONS:  # refused by the service before any parsing
        parsed = parse_request(run["proposal_raw"].encode("utf-8"))
        replayed = parsed.reason if isinstance(parsed, Violation) else "ACCEPTED"
        report.check("boundary_reason", dec["reason_code"], replayed)
        report.check("final_verdict", dec["final_verdict"], "BLOCK")
        return report

    if dec["reason_code"] == IDEMPOTENCY_CONFLICT:  # decided by the request's history, not by
        original = read_audit_row(db_path, str(reasons.get("conflicts_with")))  # its content
        report.check("original_run_exists", True, original is not None)
        if original is not None:
            held = original["run"]
            report.check("same_request",
                         (reasons.get("request_id"), run["actor_id"], run["task_id"]),
                         (held["request_id"], held["actor_id"], held["task_id"]))
            report.check("proposal_differs", True,
                         held["request_digest"] != request_digest(run["proposal_raw"]))
        report.check("final_verdict", dec["final_verdict"], "BLOCK")
        return report
    if dec["reason_code"] == REQUEST_ABANDONED:  # a run closed with no decision of its own
        report.check("final_verdict", dec["final_verdict"], "BLOCK")
        report.check("nothing_executed", True, row["execution"] is None)
        report.notes.append("closed because the run never got a decision: environmental")
        return report

    try:
        proposal = parse_proposal(run["proposal_raw"], registry=registry)
        rejected = None
    except ProposalRejected as exc:
        proposal, rejected = None, exc
    # The text that decided: the current contract, or the archived one with the stored hash.
    contract = (None if proposal is None
                else contracts.get_decided_by(proposal.op, dec["contract_hash"]))
    risk = None if proposal is None else assess(policy, proposal.op)
    if dec["contract_hash"] != (None if contract is None else contract.contract_hash):
        return report.stop("CONTRACT_CHANGED: the contract differs from the one that decided")
    if dec["policy_hash"] != (None if risk is None else risk.policy_hash):
        return report.stop("POLICY_CHANGED: the risk policy differs from the one that decided")
    report.check("risk", dec["risk_json"], None if risk is None else risk.to_json())

    stored_ob, stored_ev = dec["obligations_json"], dec["evidence_json"]
    asec = None
    if stored_ob["verify"] is not None:
        bundle = EvidenceBundle.from_json(stored_ev["verify"])
        at = from_ts(stored_ob["verify"]["evaluated_at"])
        engine = evaluate(contract, proposal, bundle, EvalContext(at))
        report.check("obligations.verify", stored_ob["verify"], engine.to_json())
        asec = AsecResult(engine.outcome, REASONS[engine.outcome], engine, bundle)
    elif contract is not None and risk is not None:
        report.notes.append("verification ended in an error; its outcome is environmental")
        asec = AsecResult(AsecOutcome.ERROR, reasons["routed_reason_code"], None, None)

    routed = route(rejected=rejected, contract=contract, risk=risk, asec=asec,
                   prior_evidence_requests=reasons.get("prior_rounds", 0))
    report.check("routed_verdict", dec["routed_verdict"], str(routed.verdict))
    report.check("routed_reason_code", reasons["routed_reason_code"], routed.reason_code)
    report.check("tier", dec["tier"], routed.tier)

    if dec["routed_verdict"] == "ALLOW" and contract is not None and contract.effect == "read":
        if dec["final_verdict"] == "ALLOW":
            report.check("final_reason_code", dec["reason_code"], "ALL_OBLIGATIONS_PASSED")
        else:
            report.notes.append(f"final verdict BLOCK/{dec['reason_code']} is environmental "
                                "(the read or its audit write failed)")
    elif dec["routed_verdict"] == "ALLOW":
        final_reason = dec["reason_code"]
        if stored_ob["commit"] is not None and stored_ev["commit"] is not None and asec:
            current = EvidenceBundle.from_json(stored_ev["commit"])
            at = from_ts(stored_ob["commit"]["evaluated_at"])
            rerun = evaluate(contract, proposal, current, EvalContext(at))
            report.check("obligations.commit", stored_ob["commit"], rerun.to_json())
            reason, _ = recheck(contract, asec.evidence, current, rerun)
            derived = reason or "ALL_OBLIGATIONS_PASSED"
            if final_reason == COUNT_REASON and derived == "ALL_OBLIGATIONS_PASSED":
                _check_count(report, db_path, run, dec, proposal, current)
            elif final_reason in DATA_DERIVED_FINALS or derived != "ALL_OBLIGATIONS_PASSED":
                report.check("final_reason_code", final_reason, derived)
            else:
                report.notes.append(f"final verdict BLOCK/{final_reason} is environmental; "
                                    "the commit-time data would have allowed it")
        else:
            report.notes.append(f"final verdict {dec['final_verdict']}/{final_reason} is "
                                "environmental (no commit-time evidence was read)")
    else:
        report.check("final_verdict", dec["final_verdict"], str(routed.verdict))
    return report
