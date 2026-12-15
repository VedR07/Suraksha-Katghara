"""The trusted pipeline, callable as a library (in-process in M4a; behind the service in M4b).

submit(raw, actor_id, task_id):
  1. one trusted-clock reading for the run (started_at, verification time)
  2. parse the untrusted proposal (pure)
  3. pipeline_runs row, in its own transaction (fails -> BLOCK AUDIT_UNAVAILABLE, nothing runs)
  4. contract, risk assessment, ASEC verification (resolver snapshot + engine)
  5. retry budget from the audit trail (only for missing refs), route. For missing refs the
     count, the routing and the decision insert happen under one write lock, so concurrent runs
     cannot exceed the budget.
  6. non-ALLOW: one decisions row through the audit writer
     ALLOW of a write: the controller transaction (controller/controller.py); after a rollback,
     a BLOCK row (routed ALLOW) through the audit writer.
     ALLOW of a read: the Tier 0 query (reads/tier0.py), then the decision row. Nothing read is
     returned unless that row was written.

actor_id and task_id come from the trusted caller (CLI flags, the session, the eval harness),
never from the proposal: the proposal schema forbids extra keys, and neither is read from it.
"""

from __future__ import annotations

import re
import time
import uuid
from collections.abc import Mapping
from pathlib import Path

from anglers_guardrail import idempotency as idem
from anglers_guardrail.asec.contracts import Contract, ContractSet, load_contracts
from anglers_guardrail.asec.engine import AsecOutcome, EngineResult
from anglers_guardrail.asec.verify import AsecResult, verify
from anglers_guardrail.audit.reader import (
    AuditUnavailable,
    RequestRecord,
    find_request,
    prior_evidence_requests,
    read_audit_row,
)
from anglers_guardrail.audit.writer import (
    REFUSED,
    WRITTEN,
    DecisionRow,
    RequestEvent,
    RunRow,
    claim_run,
    write_decision,
    write_decision_locked,
    write_decision_status,
    write_request_event,
    write_run,
)
from anglers_guardrail.clock import Clock, FixedClock, from_ts, to_ts
from anglers_guardrail.config import Settings
from anglers_guardrail.controller.controller import CommitOutcome, SqliteExecutionAdapter
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.evidence.resolver import SqliteEvidenceSource
from anglers_guardrail.ports import EvidenceSource, ExecutionAdapter
from anglers_guardrail.reads.tier0 import Reader, ReadError, run_read
from anglers_guardrail.risk.assessor import (
    PolicyError,
    RiskAssessment,
    RiskPolicy,
    assess,
    check_against_contracts,
    load_policy,
)
from anglers_guardrail.router.router import MAX_EVIDENCE_ROUNDS, Routed, route
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.schemas.evidence import EvidenceBundle
from anglers_guardrail.schemas.operations import OpSpec
from anglers_guardrail.schemas.proposal import (
    MAX_PROPOSAL_BYTES,
    Proposal,
    ProposalRejected,
    parse_proposal,
)
from anglers_guardrail.schemas.result import PipelineResult, ReadResult

TASK_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


class PipelineError(RuntimeError):
    """The pipeline refuses to start (bad contracts or policy, unsupported settings)."""


class _AlreadyClaimed(Exception):
    """Another run claimed the request_id between the lookup and this run's insert."""


_RERUN = object()  # a repeat of an allowed read: run it again, it cannot happen twice


def _raw_text(raw: str | bytes) -> tuple[str, bool]:
    """Text stored in pipeline_runs.proposal_raw, and whether it differs from the input
    (not UTF-8, or over the size cap). A lossy row is not replayable."""
    if isinstance(raw, str):
        try:
            raw.encode("utf-8")
            text, lossy = raw, False
        except UnicodeEncodeError:  # lone surrogates cannot be stored
            text, lossy = raw.encode("utf-8", errors="replace").decode("utf-8"), True
    else:
        try:
            text, lossy = bytes(raw).decode("utf-8"), False
        except UnicodeDecodeError:
            text, lossy = bytes(raw).decode("utf-8", errors="replace"), True
    if len(text) > MAX_PROPOSAL_BYTES:
        text, lossy = text[:MAX_PROPOSAL_BYTES], True
    return text, lossy


class Pipeline:
    def __init__(self, db_path: str | Path, *, clock: Clock,
                 contracts: ContractSet | None = None, policy: RiskPolicy | None = None,
                 registry: Mapping[str, OpSpec] | None = None,
                 readers: Mapping[str, Reader] | None = None, busy_timeout_s: float = 5.0,
                 hash_chain_enabled: bool = False, audit_attempts: int = 3,
                 audit_backoff_s: float = 0.05, request_min_age_s: float = 60.0) -> None:
        if hash_chain_enabled:
            raise PipelineError("the audit hash chain is not implemented yet (M4a defers it): "
                                "unset ANGLER_HASH_CHAIN")
        self.db_path = Path(db_path)
        self.clock = clock
        self.registry = default_domain().operations if registry is None else registry
        self.readers = default_domain().readers if readers is None else readers
        self.contracts = (load_contracts(registry=self.registry) if contracts is None
                          else contracts)
        if self.contracts.errors:
            raise PipelineError(f"contracts with errors: {sorted(self.contracts.errors)}")
        try:
            self.policy = load_policy() if policy is None else policy
        except PolicyError as exc:
            raise PipelineError(f"risk policy: {exc}") from exc
        problems = check_against_contracts(self.policy, self.contracts)
        problems += [f"{op}: write contract without an executor"
                     for op, c in self.contracts.contracts.items()
                     if c.effect == "write" and op not in default_domain().executors]
        problems += [f"{op}: read contract without a reader"
                     for op, c in self.contracts.contracts.items()
                     if c.effect == "read" and op not in self.readers]
        if problems:
            raise PipelineError("; ".join(problems))
        self.busy_timeout_s = busy_timeout_s
        # The two places the core touches the system of record; SQLite is the one implementation.
        self.evidence_source: EvidenceSource = SqliteEvidenceSource(self.db_path)
        self.adapter: ExecutionAdapter = SqliteExecutionAdapter(
            self.db_path, busy_timeout_s=busy_timeout_s)
        self.audit_attempts = audit_attempts
        self.audit_backoff_s = audit_backoff_s
        self.request_min_age_s = request_min_age_s  # before a run with no decision is closed

    @classmethod
    def from_settings(cls, settings: Settings, *, clock: Clock) -> Pipeline:
        return cls(settings.db_path, clock=clock, busy_timeout_s=settings.busy_timeout_s,
                   hash_chain_enabled=settings.hash_chain_enabled)

    # ── one run ─────────────────────────────────────────────────────────────────────────────

    def submit(self, raw: str | bytes, *, actor_id: str, task_id: str, client: str = "cli",
               model_id: str | None = None, scenario_id: str | None = None,
               request_id: str | None = None) -> PipelineResult:
        """Run one proposal. With a request_id the run claims it (and raises _AlreadyClaimed if
        another run holds it): call `submit_request` instead, which looks the request up
        first."""
        _check_identity(actor_id, task_id)
        latency: dict[str, float] = {}
        t0 = time.perf_counter()
        decision_id = str(uuid.uuid4())
        raw_text, lossy = _raw_text(raw)
        ctx = {"decision_id": decision_id, "actor_id": actor_id, "task_id": task_id,
               "client": client, "proposal_raw": raw_text}
        try:
            now = self.clock.now()
            started_at = to_ts(now)
        except (ValueError, TypeError, AttributeError):
            return self._unrecorded(ctx, "BAD_CLOCK")

        proposal: Proposal | None = None
        rejected: ProposalRejected | None = None
        try:
            proposal = parse_proposal(raw, registry=self.registry)
        except ProposalRejected as exc:
            rejected = exc
        latency["parse_ms"] = _ms(t0)

        run = RunRow(decision_id, started_at, actor_id, task_id,
                     None if proposal is None else proposal.op, client, model_id, scenario_id,
                     raw_text, request_id,
                     None if request_id is None else idem.request_digest(raw))
        claim = claim_run(self.db_path, run, busy_timeout_s=self.busy_timeout_s)
        if claim == REFUSED and request_id is not None:
            raise _AlreadyClaimed(request_id)
        if claim != WRITTEN:
            return self._unrecorded(ctx, "AUDIT_UNAVAILABLE", proposal=proposal)

        contract = None if proposal is None else self.contracts.get(proposal.op)
        risk = None if proposal is None else assess(self.policy, proposal.op)
        asec: AsecResult | None = None
        if proposal is not None and contract is not None and risk is not None:
            t = time.perf_counter()
            asec = verify(contract, proposal, actor_id=actor_id, source=self.evidence_source,
                          clock=FixedClock(now), task_id=task_id)
            latency["verify_ms"] = _ms(t)

        budgeted = asec is not None and asec.outcome is AsecOutcome.MISSING_REFS
        routed: Routed
        prior: int | None = 0
        rounds_left: int | None = None
        if not budgeted:
            routed = route(rejected=rejected, contract=contract, risk=risk, asec=asec,
                           prior_evidence_requests=0)

        def decision(final: Verdict, reason: str, decided_at: str,
                     commit_engine: EngineResult | None = None,
                     commit_bundle: EvidenceBundle | None = None,
                     rollback: dict[str, object] | None = None,
                     returned: dict[str, list[str]] | None = None) -> DecisionRow:
            return _decision_row(decision_id, decided_at, contract, proposal, risk, asec, routed,
                                 final, reason, commit_engine, commit_bundle, rollback, lossy,
                                 latency, returned)

        execution = None
        read: ReadResult | None = None
        commit: CommitOutcome | None = None
        if budgeted:

            def decide() -> DecisionRow:
                nonlocal routed, prior
                try:
                    prior = prior_evidence_requests(self.db_path, task_id=task_id,
                                                    op=proposal.op,
                                                    target_id=proposal.target_id)
                except AuditUnavailable:
                    prior = None
                routed = route(rejected=None, contract=contract, risk=risk, asec=asec,
                               prior_evidence_requests=prior)
                return decision(routed.verdict, routed.reason_code, started_at)

            row = write_decision_locked(self.db_path, decide,
                                        busy_timeout_s=self.busy_timeout_s,
                                        attempts=self.audit_attempts,
                                        backoff_s=self.audit_backoff_s)
            written = row is not None
            if written:
                final, reason = routed.verdict, routed.reason_code
            else:  # an unrecorded REQUEST_EVIDENCE would not count against the budget
                routed = Routed(Verdict.BLOCK, "AUDIT_UNAVAILABLE", None if risk is None
                                else risk.tier)
                final, reason = routed.verdict, routed.reason_code
            if final is Verdict.REQUEST_EVIDENCE and prior is not None:
                rounds_left = MAX_EVIDENCE_ROUNDS - prior - 1
        elif routed.verdict is not Verdict.ALLOW:
            final, reason = routed.verdict, routed.reason_code
            written = write_decision(self.db_path, decision(final, reason, started_at),
                                     busy_timeout_s=self.busy_timeout_s,
                                     attempts=self.audit_attempts,
                                     backoff_s=self.audit_backoff_s)
        elif contract.effect == "read":
            t = time.perf_counter()
            final, reason = Verdict.ALLOW, routed.reason_code
            try:
                target = asec.evidence.records[contract.target].row["id"]
                read = run_read(self.db_path, self.readers[contract.operation], target,
                                busy_timeout_s=self.busy_timeout_s)
            except ReadError as exc:
                final, reason = Verdict.BLOCK, "DB_BUSY" if exc.busy else "READ_FAILED"
            except Exception:  # a reader bug must fail closed
                final, reason = Verdict.BLOCK, "READ_FAILED"
            latency["read_ms"] = _ms(t)
            written = write_decision(
                self.db_path,
                decision(final, reason, started_at,
                         returned=None if read is None else read.returned),
                busy_timeout_s=self.busy_timeout_s, attempts=self.audit_attempts,
                backoff_s=self.audit_backoff_s)
            if not written:  # nothing that was read leaves without its audit row
                final, reason, read = Verdict.BLOCK, "AUDIT_WRITE_FAILED", None
        else:
            t = time.perf_counter()
            try:
                commit = self.adapter.commit_allow(
                    contract=contract, proposal=proposal,
                    actor_id=actor_id, task_id=task_id, decision_id=decision_id, verified=asec,
                    clock=self.clock,
                    make_decision=lambda eng, bun, at: decision(Verdict.ALLOW,
                                                                routed.reason_code, at, eng, bun))
            except Exception as exc:  # the controller must never let an error through
                commit = CommitOutcome(False, "CONTROLLER_ERROR", {"error": type(exc).__name__})
            latency["commit_ms"] = _ms(t)
            if commit.committed:
                final, reason, written, execution = (Verdict.ALLOW, commit.reason_code, True,
                                                      commit.execution)
            else:
                final, reason = Verdict.BLOCK, commit.reason_code
                written = write_decision(
                    self.db_path,
                    decision(final, reason, self._decided_at(commit, started_at), commit.engine,
                             commit.evidence, {"reason_code": reason, **commit.detail}),
                    busy_timeout_s=self.busy_timeout_s, attempts=self.audit_attempts,
                    backoff_s=self.audit_backoff_s)
        latency["total_ms"] = _ms(t0)

        audit_row = None
        if written:
            try:
                audit_row = read_audit_row(self.db_path, decision_id)
            except AuditUnavailable:
                audit_row = None
        return PipelineResult(
            decision_id=decision_id, actor_id=actor_id, task_id=task_id, client=client,
            proposal_raw=raw_text, proposal=proposal,
            parse_error=None if rejected is None else str(rejected),
            contract_hash=None if contract is None else contract.contract_hash,
            policy_hash=None if risk is None else risk.policy_hash, risk=risk, asec=asec,
            commit_engine=None if commit is None else commit.engine,
            commit_evidence=None if commit is None else commit.evidence,
            routed_verdict=routed.verdict, final_verdict=final, reason_code=reason,
            reasons=dict(routed.reasons), execution=execution,
            audit_status="WRITTEN" if written else "MISSING", audit_row=audit_row,
            evidence_rounds_left=rounds_left, latency_ms=latency, read=read)

    def record_rejection(self, raw: str | bytes, *, actor_id: str, task_id: str,
                         reason_code: str, client: str, model_id: str | None = None,
                         scenario_id: str | None = None) -> str | None:
        """Audit a request refused before it became a proposal (the service boundary): a run row
        and a BLOCK decision under the session's identity. Returns the decision id, or None if it
        could not be written. Nothing is verified or executed."""
        decision_id = str(uuid.uuid4())
        raw_text, lossy = _raw_text(raw)
        try:
            at = to_ts(self.clock.now())
        except (ValueError, TypeError, AttributeError):
            return None
        run = RunRow(decision_id, at, actor_id, task_id, None, client, model_id, scenario_id,
                     raw_text)
        if not write_run(self.db_path, run, busy_timeout_s=self.busy_timeout_s):
            return None
        routed = Routed(Verdict.BLOCK, reason_code, None)
        row = _decision_row(decision_id, at, None, None, None, None, routed, Verdict.BLOCK,
                            reason_code, None, None, None, lossy, {})
        written = write_decision(self.db_path, row, busy_timeout_s=self.busy_timeout_s,
                                 attempts=self.audit_attempts, backoff_s=self.audit_backoff_s)
        return decision_id if written else None

    # ── requests (M7.5) ─────────────────────────────────────────────────────────────────────

    def submit_request(self, raw: str | bytes, *, request_id: str, actor_id: str, task_id: str,
                       client: str = "cli", model_id: str | None = None,
                       scenario_id: str | None = None
                       ) -> PipelineResult | idem.StoredResult:
        """`submit` for a request the agent may repeat. The first run to claim (actor_id,
        task_id, request_id) owns it. A repeat with the same proposal is answered from the
        original's audit row and never reaches the pipeline; a repeat with another proposal is
        a BLOCK IDEMPOTENCY_CONFLICT; a repeat of a run that never got a decision is closed once
        it is old enough (REQUEST_ABANDONED). An allowed read is the one exception: its text is
        not kept, and running it again changes nothing, so it runs as a new audited run.

        If the audit trail cannot be read, AuditUnavailable is raised, never a BLOCK: this may
        be a repeat of a request that executed."""
        _check_identity(actor_id, task_id)
        if type(request_id) is not str or not idem.REQUEST_ID_RE.fullmatch(request_id):
            raise ValueError("request_id must be 32 lowercase hex characters")
        who = {"actor_id": actor_id, "task_id": task_id, "client": client,
               "model_id": model_id, "scenario_id": scenario_id}
        digest = idem.request_digest(raw)
        for _ in range(4):
            found = find_request(self.db_path, actor_id=actor_id, task_id=task_id,
                                 request_id=request_id)
            if found is None:
                try:
                    return self.submit(raw, request_id=request_id, **who)
                except _AlreadyClaimed:
                    continue  # another run won the claim: answer as a repeat
            answer = self._repeat(found, raw, digest, request_id, who)
            if answer is _RERUN:
                return self.submit(raw, **who)
            if answer is not None:
                return answer
        raise AuditUnavailable("the request kept changing under the lookup")

    def request_status(self, *, request_id: str, actor_id: str,
                       task_id: str) -> idem.RequestStatus:
        """What is known about a request, and the query itself is audited. UNKNOWN does not
        mean the request will never run: it may still be on its way. Sending it again is safe."""
        _check_identity(actor_id, task_id)
        if type(request_id) is not str or not idem.REQUEST_ID_RE.fullmatch(request_id):
            raise ValueError("request_id must be 32 lowercase hex characters")
        found = find_request(self.db_path, actor_id=actor_id, task_id=task_id,
                             request_id=request_id)
        response = None
        if found is None:
            state = idem.UNKNOWN
        elif not found.decided:
            state = idem.IN_PROGRESS
        else:
            state = idem.DECIDED
            if not _is_allowed_read(found):
                response = idem.rebuild_response(read_audit_row(self.db_path, found.decision_id))
        self._record_event(idem.STATUS_QUERY, request_id, actor_id, task_id,
                           None if found is None else found.decision_id, state)
        return idem.RequestStatus(state, response)

    def _repeat(self, found: RequestRecord, raw: str | bytes, digest: str, request_id: str,
                who: dict[str, object]):
        """The answer to a repeated request: a StoredResult, a conflict, _RERUN, or None when
        the lookup should be made again (the original was just closed)."""
        if found.digest != digest:
            return self._conflict(found, raw, request_id, who)
        if found.decided:
            if _is_allowed_read(found):
                return _RERUN
            response = idem.rebuild_response(read_audit_row(self.db_path, found.decision_id))
            self._record_event(idem.DUPLICATE_RETURNED, request_id, who["actor_id"],
                               who["task_id"], found.decision_id, response.reason_code)
            return idem.StoredResult(found.decision_id, response)
        now = self.clock.now()
        age = (now - from_ts(found.started_at)).total_seconds()
        if age < self.request_min_age_s:
            self._record_event(idem.DUPLICATE_RETURNED, request_id, who["actor_id"],
                               who["task_id"], found.decision_id, idem.REQUEST_IN_PROGRESS)
            return idem.StoredResult(found.decision_id, None)
        # Old enough, and no decision. The decision row is the fence: each run has exactly one,
        # and an ALLOW's is written in the same transaction as its business write. Writing this
        # one means the original can never commit; if the original committed first, this insert
        # is refused and the next lookup finds its real decision.
        routed = Routed(Verdict.BLOCK, idem.REQUEST_ABANDONED, None,
                        {"request_id": request_id, "min_age_s": self.request_min_age_s})
        sealed = _decision_row(found.decision_id, to_ts(now), None, None, None, None, routed,
                               Verdict.BLOCK, idem.REQUEST_ABANDONED, None, None, None, False,
                               {})
        status = write_decision_status(self.db_path, sealed, busy_timeout_s=self.busy_timeout_s,
                                       attempts=self.audit_attempts,
                                       backoff_s=self.audit_backoff_s)
        if status not in (WRITTEN, REFUSED):
            raise AuditUnavailable("could not close the unfinished request")
        return None

    def _conflict(self, found: RequestRecord, raw: str | bytes, request_id: str,
                  who: dict[str, object]) -> PipelineResult:
        """A different proposal under a claimed request_id: BLOCK, audited as a run of its own
        (without the request_id, which the original holds)."""
        decision_id = str(uuid.uuid4())
        raw_text, lossy = _raw_text(raw)
        ctx = {"decision_id": decision_id, "actor_id": who["actor_id"],
               "task_id": who["task_id"], "client": who["client"], "proposal_raw": raw_text}
        at = to_ts(self.clock.now())
        run = RunRow(decision_id, at, who["actor_id"], who["task_id"], None, who["client"],
                     who["model_id"], who["scenario_id"], raw_text)
        if not write_run(self.db_path, run, busy_timeout_s=self.busy_timeout_s):
            return self._unrecorded(ctx, "AUDIT_UNAVAILABLE")
        reasons = {"request_id": request_id, "conflicts_with": found.decision_id}
        routed = Routed(Verdict.BLOCK, idem.IDEMPOTENCY_CONFLICT, None, reasons)
        row = _decision_row(decision_id, at, None, None, None, None, routed, Verdict.BLOCK,
                            idem.IDEMPOTENCY_CONFLICT, None, None, None, lossy, {})
        if not write_decision(self.db_path, row, busy_timeout_s=self.busy_timeout_s,
                              attempts=self.audit_attempts, backoff_s=self.audit_backoff_s):
            return self._unrecorded(ctx, "AUDIT_UNAVAILABLE")
        return self._unrecorded(ctx, idem.IDEMPOTENCY_CONFLICT, reasons=reasons, written=True)

    def _record_event(self, kind: str, request_id: str, actor_id: object, task_id: object,
                      original: str | None, result: str) -> None:
        event = RequestEvent(str(uuid.uuid4()), to_ts(self.clock.now()), request_id, actor_id,
                             task_id, original, kind, result)
        if not write_request_event(self.db_path, event, busy_timeout_s=self.busy_timeout_s,
                                   attempts=self.audit_attempts,
                                   backoff_s=self.audit_backoff_s):
            raise AuditUnavailable("could not record the request event")

    def _decided_at(self, commit: CommitOutcome, fallback: str) -> str:
        if commit.engine is not None and commit.engine.evaluated_at != "invalid-clock":
            return commit.engine.evaluated_at
        try:
            return to_ts(self.clock.now())
        except (ValueError, TypeError, AttributeError):
            return fallback

    def _unrecorded(self, ctx: dict[str, str], reason: str, proposal: Proposal | None = None,
                    *, reasons: dict[str, object] | None = None,
                    written: bool = False) -> PipelineResult:
        """A BLOCK that executed nothing. By default it has no audit rows (the run could not even
        be recorded); `written` is for a BLOCK whose rows were written by the caller."""
        return PipelineResult(
            decision_id=ctx["decision_id"], actor_id=ctx["actor_id"], task_id=ctx["task_id"],
            client=ctx["client"], proposal_raw=ctx["proposal_raw"], proposal=proposal,
            parse_error=None, contract_hash=None, policy_hash=None, risk=None, asec=None,
            commit_engine=None, commit_evidence=None, routed_verdict=Verdict.BLOCK,
            final_verdict=Verdict.BLOCK, reason_code=reason, reasons=dict(reasons or {}),
            execution=None, audit_status="WRITTEN" if written else "MISSING", audit_row=None)


def _check_identity(actor_id: str, task_id: str) -> None:
    if type(task_id) is not str or not TASK_ID_RE.fullmatch(task_id):
        raise ValueError("task_id must be 1-64 characters from [A-Za-z0-9_.:-]")
    if type(actor_id) is not str or not 1 <= len(actor_id) <= 64:
        raise ValueError("actor_id must be a 1-64 character string")


def _is_allowed_read(found: RequestRecord) -> bool:
    return found.effect == "read" and found.final_verdict == "ALLOW"


def _ms(t: float) -> float:
    return round((time.perf_counter() - t) * 1000, 3)


def _decision_row(decision_id: str, decided_at: str, contract: Contract | None,
                  proposal: Proposal | None, risk: RiskAssessment | None,
                  asec: AsecResult | None, routed: Routed, final: Verdict, reason: str,
                  commit_engine: EngineResult | None, commit_bundle: EvidenceBundle | None,
                  rollback: dict[str, object] | None, lossy: bool, latency: dict[str, float],
                  returned: dict[str, list[str]] | None = None) -> DecisionRow:
    reasons: dict[str, object] = {"routed_reason_code": routed.reason_code, **routed.reasons}
    if rollback is not None:
        reasons["rollback"] = rollback
    if lossy:
        reasons["raw_lossy"] = True
    if returned is not None:  # ids only: message text is not copied into the audit trail
        reasons["returned"] = returned
    engine = None if asec is None else asec.engine
    return DecisionRow(
        decision_id=decision_id, decided_at=decided_at,
        effect="none" if contract is None else contract.effect,
        routed_verdict=str(routed.verdict), final_verdict=str(final), reason_code=reason,
        reasons=reasons, tier=routed.tier, risk=None if risk is None else risk.to_json(),
        contract_id=None if contract is None else contract.operation,
        contract_hash=None if contract is None else contract.contract_hash,
        policy_hash=None if risk is None else risk.policy_hash,
        obligations={"verify": None if engine is None else engine.to_json(),
                     "commit": None if commit_engine is None else commit_engine.to_json()},
        evidence={"verify": None if asec is None or asec.evidence is None
                  else asec.evidence.to_json(),
                  "commit": None if commit_bundle is None else commit_bundle.to_json()},
        evidence_refs={} if proposal is None else proposal.to_dict()["evidence_refs"],
        missing_refs=[] if engine is None else list(engine.missing_refs),
        latency=dict(latency))
