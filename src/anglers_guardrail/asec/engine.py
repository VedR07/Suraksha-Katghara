"""Generic engine: ordered obligation evaluation, short-circuit on FAIL.

`evaluate` is pure: it reads only the contract, the parsed proposal, the evidence bundle and the
time in the EvalContext. No database, no clock of its own, no I/O. Replay can therefore re-run
it on a stored bundle and must get an identical result.

For each obligation, in contract order:
  1. after an earlier FAIL                      -> SKIPPED(after_fail)          (X2)
  2. depends on an evidence_ref that is missing -> SKIPPED(missing_ref)         (X3)
  3. otherwise its arguments are built and the predicate is called (fail-closed). UNDECIDABLE
     does not stop evaluation.

Combined outcome, first match wins: any FAIL -> FAIL; any UNDECIDABLE -> UNDECIDABLE; any missing
ref -> MISSING_REFS; otherwise PASS, and only if every obligation was evaluated and passed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from anglers_guardrail.asec.contracts import WHOLE_PROPOSAL, Const, Contract, Obligation, PathArg
from anglers_guardrail.asec.predicates import (
    EvalContext,
    Operand,
    PredicateResult,
    call_predicate,
)
from anglers_guardrail.clock import to_ts
from anglers_guardrail.schemas.decisions import ObligationOutcome, PredicateOutcome, SkipReason
from anglers_guardrail.schemas.evidence import EvidenceBundle, EvidenceRecord
from anglers_guardrail.schemas.proposal import Proposal

ARG_UNRESOLVED = "ARG_UNRESOLVED"
ENGINE_INVARIANT = "ENGINE_INVARIANT"


class AsecOutcome(StrEnum):
    PASS = "PASS"  # noqa: S105 - an outcome name, not a password
    FAIL = "FAIL"
    UNDECIDABLE = "UNDECIDABLE"
    MISSING_REFS = "MISSING_REFS"
    ERROR = "ERROR"  # resolver or engine error


@dataclass(frozen=True)
class ObligationResult:
    index: int
    name: str
    predicate: str
    outcome: ObligationOutcome
    skip_reason: SkipReason | None
    result: PredicateResult | None  # None when SKIPPED
    evidence: tuple[str, ...]
    refs: tuple[str, ...]

    @property
    def reason_code(self) -> str | None:
        return None if self.result is None else self.result.reason_code

    def to_json(self) -> dict[str, object]:
        return {
            "index": self.index, "name": self.name, "predicate": self.predicate,
            "outcome": str(self.outcome),
            "skip_reason": None if self.skip_reason is None else str(self.skip_reason),
            "result": None if self.result is None else self.result.to_json(),
            "evidence": list(self.evidence), "refs": list(self.refs),
        }


@dataclass(frozen=True)
class EngineResult:
    operation: str
    contract_hash: str
    evaluated_at: str
    outcome: AsecOutcome
    obligations: tuple[ObligationResult, ...]
    missing_refs: tuple[str, ...]
    decisive: ObligationResult | None  # first FAIL, else first UNDECIDABLE
    detail: str | None = None

    def to_json(self) -> dict[str, object]:
        return {
            "operation": self.operation, "contract_hash": self.contract_hash,
            "evaluated_at": self.evaluated_at, "outcome": str(self.outcome),
            "obligations": [o.to_json() for o in self.obligations],
            "missing_refs": list(self.missing_refs),
            "decisive": None if self.decisive is None else self.decisive.name,
            "detail": self.detail,
        }


def _build_args(ob: Obligation, proposal: Proposal,
                records: Mapping[str, EvidenceRecord]) -> dict[str, Operand | EvidenceRecord]:
    args: dict[str, Operand | EvidenceRecord] = {}
    for name, arg in ob.args.items():
        if isinstance(arg, Const):
            args[name] = Operand("const", arg.value)
        elif isinstance(arg, PathArg) and arg.root == WHOLE_PROPOSAL:
            # Only the core's own obligations use this (the task-scope check); a contract file
            # cannot name it. The operand is what a decision records, so it is the same for every
            # check but the pin check (core rules version 3, the only one that reads the
            # references): the decisions recorded under version 2 replay with the text they had.
            whole: dict[str, object] = {"op": proposal.op, "target_id": proposal.target_id,
                                        "params": proposal.params.model_dump()}
            check = ob.args.get("check")
            if isinstance(check, Const) and check.value == "ref":
                whole["evidence_refs"] = {k: v for k, v in
                                          proposal.evidence_refs.model_dump().items()
                                          if v is not None}
            args[name] = Operand(WHOLE_PROPOSAL, whole)
        elif isinstance(arg, PathArg) and arg.from_proposal:
            args[name] = Operand(arg.path, proposal.field_value(arg.path))
        elif isinstance(arg, PathArg):
            record = records[arg.root]  # KeyError -> ARG_UNRESOLVED
            if arg.field is None:
                args[name] = record
            elif record.found:
                args[name] = Operand(arg.path, record.row[arg.field])  # KeyError likewise
            else:
                args[name] = Operand(arg.path, None)
        else:
            raise TypeError(f"unknown argument {arg!r}")
    return args


def _combine(results: list[ObligationResult],
             missing: tuple[str, ...]) -> tuple[AsecOutcome, str | None]:
    outcomes = [r.outcome for r in results]
    if ObligationOutcome.FAIL in outcomes:
        return AsecOutcome.FAIL, None
    if ObligationOutcome.UNDECIDABLE in outcomes:
        return AsecOutcome.UNDECIDABLE, None
    if missing:
        return AsecOutcome.MISSING_REFS, None
    if outcomes and all(o is ObligationOutcome.PASS for o in outcomes):
        return AsecOutcome.PASS, None
    return AsecOutcome.UNDECIDABLE, ENGINE_INVARIANT


def evaluate(contract: Contract, proposal: Proposal, bundle: EvidenceBundle,
             ctx: EvalContext) -> EngineResult:
    if proposal.op != contract.operation:
        raise ValueError(f"contract {contract.operation} cannot verify {proposal.op}")
    missing = tuple(sorted(proposal.missing_refs))
    results: list[ObligationResult] = []
    failed = False
    for i, ob in enumerate(contract.obligations):
        skip: SkipReason | None = None
        if failed:
            skip = SkipReason.AFTER_FAIL
        elif ob.refs & proposal.missing_refs:
            skip = SkipReason.MISSING_REF
        result: PredicateResult | None = None
        if skip is None:
            try:
                args = _build_args(ob, proposal, bundle.records)
            except (KeyError, TypeError) as exc:
                result = PredicateResult(ob.predicate, PredicateOutcome.UNDECIDABLE, "?", (),
                                         ARG_UNRESOLVED, f"cannot resolve argument: {exc}")
            else:
                result = call_predicate(ob.predicate, ctx, args)
            outcome = ObligationOutcome(result.outcome.value)
            failed = failed or outcome is ObligationOutcome.FAIL
        else:
            outcome = ObligationOutcome.SKIPPED
        results.append(ObligationResult(i, ob.name, ob.predicate, outcome, skip, result,
                                        tuple(sorted(ob.evidence)), tuple(sorted(ob.refs))))
    combined, detail = _combine(results, missing)
    decisive = (next((r for r in results if r.outcome is ObligationOutcome.FAIL), None)
                or next((r for r in results if r.outcome is ObligationOutcome.UNDECIDABLE),
                        None))
    try:
        evaluated_at = to_ts(ctx.now)
    except (ValueError, AttributeError, TypeError):
        evaluated_at = "invalid-clock"
    return EngineResult(contract.operation, contract.contract_hash, evaluated_at, combined,
                        tuple(results), missing, decisive, detail)
