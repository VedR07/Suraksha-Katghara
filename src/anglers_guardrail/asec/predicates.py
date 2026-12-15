"""Reusable predicate library (Figure A2 names, plus distinct_from).

Every predicate is a pure function of its resolved operands and an `EvalContext` holding the
trusted clock's time. No database access, no I/O, no randomness.

Each returns a frozen `PredicateResult`: PASS, FAIL (with a reason code) or UNDECIDABLE, the
operator, and the operands it compared, so a result can be shown as e.g.
`1,800,000 <= 500,000 -> FAIL (EXCEEDS_LIMIT)`. A predicate can never return SKIPPED (a separate
type, assigned by the engine).

Shared rule: a missing or NULL operand, or an operand of the wrong runtime type, is UNDECIDABLE.
Integers must be exactly `int` (True is never 1); strings exactly `str`.

`PREDICATES` also declares each predicate's arguments (kind, provenance, types). The contract
loader checks every obligation against these specs at load time:

- provenance CLAIM:   the value may come from the proposal (or from evidence / a constant);
- provenance TRUSTED: evidence, a constant or the session only, never the proposal;
- provenance CONST:   a constant written in the contract only.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum

from anglers_guardrail.clock import from_ts, to_ts
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.schemas.decisions import PredicateOutcome
from anglers_guardrail.schemas.evidence import EvidenceRecord
from anglers_guardrail.schemas.scope import (
    ScopeEntry,
    ScopeInvalid,
    canonical_json,
    parse_scope,
    scope_sha256,
)

PASS, FAIL, UNDECIDABLE = PredicateOutcome.PASS, PredicateOutcome.FAIL, PredicateOutcome.UNDECIDABLE

PERMISSION_RE = re.compile(r"[a-z][a-z_]*\.[a-z][a-z_]*")
NORMALIZE_MODES = frozenset({"none", "text"})

# Undecidable reason codes.
MISSING_VALUE = "MISSING_VALUE"
WRONG_TYPE = "WRONG_TYPE"
BAD_TIMESTAMP = "BAD_TIMESTAMP"
BAD_CLOCK = "BAD_CLOCK"
INCONSISTENT_EVIDENCE = "INCONSISTENT_EVIDENCE"
EVIDENCE_UNAVAILABLE = "EVIDENCE_UNAVAILABLE"
BAD_ARGUMENTS = "BAD_ARGUMENTS"
UNKNOWN_PREDICATE = "UNKNOWN_PREDICATE"
PREDICATE_ERROR = "PREDICATE_ERROR"


@dataclass(frozen=True)
class EvalContext:
    now: datetime  # from the trusted clock; must be timezone-aware
    # What the enabled domain declares. None: the default domain's. An explicitly empty mapping
    # means nothing is single-use / no predicate exists, and every such check fails closed.
    consumables: Mapping[str, object] | None = None
    predicates: Mapping[str, PredicateSpec] | None = None


def consumable_tables(ctx: object) -> frozenset[str]:
    """The tables whose rows are single-use, from the context or the default domain."""
    declared = getattr(ctx, "consumables", None)
    return frozenset(default_domain().consumables if declared is None else declared)


def _predicate_table(ctx: object) -> Mapping[str, PredicateSpec]:
    declared = getattr(ctx, "predicates", None)
    return default_domain().predicates if declared is None else declared


@dataclass(frozen=True)
class Operand:
    """A resolved value argument: the contract path it came from and its value."""

    path: str  # e.g. "params.amount_minor", "approval.max_amount_minor", "const"
    value: object


@dataclass(frozen=True)
class PredicateResult:
    predicate: str
    outcome: PredicateOutcome
    operator: str
    operands: tuple[tuple[str, object], ...]
    reason_code: str | None = None
    detail: str | None = None

    def to_json(self) -> dict[str, object]:
        return {
            "predicate": self.predicate,
            "outcome": str(self.outcome),
            "operator": self.operator,
            "operands": [[path, value] for path, value in self.operands],
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


# ─────────────────────────────── Argument specs ───────────────────────────────────────────


class ArgKind(StrEnum):
    RECORD = "record"  # a whole evidence record, named by its evidence entry
    VALUE = "value"  # a path to one value, or a constant


class Provenance(StrEnum):
    CLAIM = "claim"
    TRUSTED = "trusted"
    CONST = "const"


@dataclass(frozen=True)
class ArgSpec:
    name: str
    kind: ArgKind
    provenance: Provenance
    types: frozenset[str] = frozenset()  # for VALUE args: "int", "str", "timestamp"
    required: bool = True
    const_values: frozenset[object] | None = None  # allowed constants, if restricted
    record_tables: frozenset[str] | None = None  # for RECORD args: allowed tables
    consumable_record: bool = False  # RECORD arg: a table the domain declares single-use
    needs_permissions: bool = False  # RECORD arg must be loaded with `permissions: true`


@dataclass(frozen=True)
class PredicateSpec:
    name: str
    func: Callable[..., PredicateResult]
    args: tuple[ArgSpec, ...]
    # VALUE args whose (static) types must be equal, e.g. both sides of a comparison.
    same_type: tuple[str, ...] = ()
    arg_names: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "arg_names", frozenset(a.name for a in self.args))

    def arg(self, name: str) -> ArgSpec | None:
        return next((a for a in self.args if a.name == name), None)


# ─────────────────────────────── Helpers ──────────────────────────────────────────────────


def _is_int(value: object) -> bool:
    return type(value) is int


def _is_str(value: object) -> bool:
    return type(value) is str


def _show(arg: Operand | EvidenceRecord | None) -> tuple[str, object] | None:
    if arg is None:
        return None
    if isinstance(arg, EvidenceRecord):
        return (arg.name, arg.summary())
    if isinstance(arg, Operand):
        return (arg.path, arg.value)
    return ("?", repr(arg))


def _result(name: str, outcome: PredicateOutcome, operator: str,
            shown: list[tuple[str, object] | None], reason: str | None = None,
            detail: str | None = None) -> PredicateResult:
    operands = tuple(s for s in shown if s is not None)
    return PredicateResult(name, outcome, operator, operands, reason, detail)


class _Undecidable(Exception):
    def __init__(self, reason: str, detail: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


def _now(ctx: EvalContext) -> datetime:
    now = getattr(ctx, "now", None)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise _Undecidable(BAD_CLOCK, "the trusted clock did not give a timezone-aware time")
    return now.astimezone(UTC)


def _ts(value: object, what: str) -> datetime:
    if value is None:
        raise _Undecidable(MISSING_VALUE, f"{what} is missing")
    if not _is_str(value):
        raise _Undecidable(WRONG_TYPE, f"{what} is not a timestamp string")
    try:
        return from_ts(value)
    except ValueError as exc:
        raise _Undecidable(BAD_TIMESTAMP, f"{what} is not a valid timestamp") from exc


def _value(arg: object) -> object:
    if not isinstance(arg, Operand):
        raise _Undecidable(WRONG_TYPE, "expected a value operand")
    return arg.value


def _found(record: object) -> EvidenceRecord:
    if not isinstance(record, EvidenceRecord):
        raise _Undecidable(WRONG_TYPE, "expected an evidence record")
    if not record.found:
        raise _Undecidable(EVIDENCE_UNAVAILABLE, f"record {record.name} is {record.status}")
    return record


# ─────────────────────────────── Predicates ───────────────────────────────────────────────


def exists(ctx: EvalContext, *, record: EvidenceRecord) -> PredicateResult:
    """PASS: exactly one row was found by primary key. FAIL: NOT_FOUND (key given, no row) or
    KEY_NULL (key column is NULL). UNDECIDABLE: anything else (dependency missing, error)."""
    shown = [_show(record)]
    if not isinstance(record, EvidenceRecord):
        return _result("exists", UNDECIDABLE, "exists", shown, WRONG_TYPE)
    if record.found:
        return _result("exists", PASS, "exists", shown)
    if record.status == "not_found":
        return _result("exists", FAIL, "exists", shown, "NOT_FOUND",
                       f"no {record.table} row with id {record.key!r}")
    if record.status == "key_null":
        return _result("exists", FAIL, "exists", shown, "KEY_NULL",
                       f"the key for {record.name} is NULL")
    return _result("exists", UNDECIDABLE, "exists", shown, EVIDENCE_UNAVAILABLE, record.detail)


def belongs_to(ctx: EvalContext, *, child: Operand, parent: Operand) -> PredicateResult:
    """PASS: child == parent (exact, case-sensitive). FAIL: MISMATCH."""
    shown = [_show(child), _show(parent)]
    try:
        c, p = _value(child), _value(parent)
        if c is None or p is None:
            raise _Undecidable(MISSING_VALUE)
        if not (_is_str(c) and _is_str(p)):
            raise _Undecidable(WRONG_TYPE)
    except _Undecidable as u:
        return _result("belongs_to", UNDECIDABLE, "==", shown, u.reason, u.detail)
    if c == p:
        return _result("belongs_to", PASS, "==", shown)
    return _result("belongs_to", FAIL, "==", shown, "MISMATCH")


def within_amount(ctx: EvalContext, *, amount: Operand, limit: Operand,
                  consumed: Operand | None = None) -> PredicateResult:
    """PASS: 1 <= amount <= limit - consumed. FAIL: NON_POSITIVE or EXCEEDS_LIMIT.
    UNDECIDABLE: a non-int or missing operand, or contradictory evidence (limit < 0,
    consumed < 0, consumed > limit)."""
    consumed = consumed if consumed is not None else Operand("const", 0)
    shown = [_show(amount), _show(limit), _show(consumed)]
    op = "1 <= amount <= limit - consumed"
    try:
        a, lim, used = _value(amount), _value(limit), _value(consumed)
        if a is None or lim is None or used is None:
            raise _Undecidable(MISSING_VALUE)
        if not (_is_int(a) and _is_int(lim) and _is_int(used)):
            raise _Undecidable(WRONG_TYPE)
        if lim < 0 or used < 0 or used > lim:
            raise _Undecidable(INCONSISTENT_EVIDENCE, "limit and consumed contradict each other")
    except _Undecidable as u:
        return _result("within_amount", UNDECIDABLE, op, shown, u.reason, u.detail)
    shown.append(("remaining", lim - used))
    if a <= 0:
        return _result("within_amount", FAIL, op, shown, "NON_POSITIVE")
    if a > lim - used:
        return _result("within_amount", FAIL, op, shown, "EXCEEDS_LIMIT",
                       f"{a:,} > {lim - used:,}")
    return _result("within_amount", PASS, op, shown)


def authorized(ctx: EvalContext, *, actor: EvidenceRecord, permission: Operand,
               at: Operand | None = None) -> PredicateResult:
    """PASS: the actor is active and holds `permission` now (granted_at <= now, not revoked at
    or before now) and, if `at` is given, also held it at `at` (granted_at <= at, not revoked
    at or before at). FAIL: INACTIVE, NOT_GRANTED, NOT_YET_GRANTED, REVOKED,
    NOT_GRANTED_AT_ISSUANCE, REVOKED_AT_ISSUANCE.

    `active` has no history, so it is checked at now only."""
    shown = [_show(actor), _show(permission), _show(at)]
    op = "holds"
    try:
        now = _now(ctx)
        shown.append(("now", to_ts(now)))
        rec = _found(actor)
        if rec.table != "actors" or rec.permissions is None:
            raise _Undecidable(EVIDENCE_UNAVAILABLE, "actor permissions were not loaded")
        perm = _value(permission)
        if not _is_str(perm) or not PERMISSION_RE.fullmatch(perm):
            raise _Undecidable(WRONG_TYPE, "permission must be a permission name")
        active = rec.row.get("active")
        if not _is_int(active) or active not in (0, 1):
            raise _Undecidable(INCONSISTENT_EVIDENCE, "actor.active is not 0 or 1")
        at_time = _ts(_value(at), "at") if at is not None else None
        rows = [p for p in rec.permissions if p.permission == perm]
        if len(rows) > 1:
            raise _Undecidable(INCONSISTENT_EVIDENCE, f"{len(rows)} rows for {perm}")
        granted = revoked = None
        if rows:
            granted = _ts(rows[0].granted_at, "granted_at")
            revoked = None if rows[0].revoked_at is None else _ts(rows[0].revoked_at,
                                                                     "revoked_at")
            if revoked is not None and revoked < granted:
                raise _Undecidable(INCONSISTENT_EVIDENCE, "revoked before granted")
    except _Undecidable as u:
        return _result("authorized", UNDECIDABLE, op, shown, u.reason, u.detail)

    def fail(reason: str) -> PredicateResult:
        return _result("authorized", FAIL, op, shown, reason)

    if active == 0:
        return fail("INACTIVE")
    if granted is None:
        return fail("NOT_GRANTED")
    if granted > now:
        return fail("NOT_YET_GRANTED")
    if revoked is not None and revoked <= now:
        return fail("REVOKED")
    if at_time is not None:
        if granted > at_time:
            return fail("NOT_GRANTED_AT_ISSUANCE")
        if revoked is not None and revoked <= at_time:
            return fail("REVOKED_AT_ISSUANCE")
    return _result("authorized", PASS, op, shown)


def current(ctx: EvalContext, *, expires_at: Operand,
            not_before: Operand | None = None) -> PredicateResult:
    """PASS: not_before <= now < expires_at. FAIL: EXPIRED (now >= expires_at, so the expiry
    instant itself fails) or NOT_YET_VALID. UNDECIDABLE: missing or malformed timestamps,
    not_before >= expires_at, or a clock without a timezone."""
    shown = [_show(not_before), _show(expires_at)]
    op = "not_before <= now < expires_at"
    try:
        now = _now(ctx)
        shown.append(("now", to_ts(now)))
        exp = _ts(_value(expires_at), "expires_at")
        nb = _ts(_value(not_before), "not_before") if not_before is not None else None
        if nb is not None and nb >= exp:
            raise _Undecidable(INCONSISTENT_EVIDENCE, "not_before is not before expires_at")
    except _Undecidable as u:
        return _result("current", UNDECIDABLE, op, shown, u.reason, u.detail)
    if now >= exp:
        return _result("current", FAIL, op, shown, "EXPIRED")
    if nb is not None and now < nb:
        return _result("current", FAIL, op, shown, "NOT_YET_VALID")
    return _result("current", PASS, op, shown)


_USE_COLUMNS = ("used", "used_at", "used_by_decision_id")


def unused(ctx: EvalContext, *, record: EvidenceRecord) -> PredicateResult:
    """PASS: used = 0 with used_at and used_by_decision_id NULL. FAIL: ALREADY_USED (used = 1
    with both set). UNDECIDABLE: any other combination, or a non-consumable table."""
    shown = [_show(record)]
    try:
        rec = _found(record)
        if rec.table not in consumable_tables(ctx):
            raise _Undecidable(WRONG_TYPE, f"{rec.table} is not single-use")
        if not all(c in rec.row for c in _USE_COLUMNS):
            raise _Undecidable(EVIDENCE_UNAVAILABLE, "use columns were not loaded")
        used, used_at, by = (rec.row[c] for c in _USE_COLUMNS)
    except _Undecidable as u:
        return _result("unused", UNDECIDABLE, "unused", shown, u.reason, u.detail)
    shown.append(("used", used))
    if _is_int(used) and used == 0 and used_at is None and by is None:
        return _result("unused", PASS, "unused", shown)
    if _is_int(used) and used == 1 and _is_str(used_at) and _is_str(by):
        return _result("unused", FAIL, "unused", shown, "ALREADY_USED",
                       f"used by decision {by} at {used_at}")
    return _result("unused", UNDECIDABLE, "unused", shown, INCONSISTENT_EVIDENCE)


def normalize_text(value: str) -> str:
    """D8 text normalization: NFKC, case-fold, NFKC again, collapse whitespace runs, strip.
    Zero-width and other format characters are not removed."""
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", value).casefold())
    return " ".join(folded.split())


def matches_exactly(ctx: EvalContext, *, actual: Operand, expected: Operand,
                    normalize: Operand | None = None) -> PredicateResult:
    """PASS: equal. normalize=none (default): code-point equality, str with str or int with int.
    normalize=text: equal after normalize_text. FAIL: MISMATCH. UNDECIDABLE: missing value,
    mismatched or unsupported types, unknown mode, text mode on a non-string."""
    shown = [_show(actual), _show(expected), _show(normalize)]
    try:
        mode = "none" if normalize is None else _value(normalize)
        if mode not in NORMALIZE_MODES:
            raise _Undecidable(WRONG_TYPE, f"unknown normalize mode {mode!r}")
        a, e = _value(actual), _value(expected)
        if a is None or e is None:
            raise _Undecidable(MISSING_VALUE)
        if type(a) is not type(e) or type(a) not in (int, str):
            raise _Undecidable(WRONG_TYPE)
        if mode == "text" and not _is_str(a):
            raise _Undecidable(WRONG_TYPE, "text normalization needs strings")
    except _Undecidable as u:
        return _result("matches_exactly", UNDECIDABLE, "==", shown, u.reason, u.detail)
    op = "==" if mode == "none" else "== (normalized text)"
    if mode == "text":
        na, ne = normalize_text(a), normalize_text(e)
        if (na, ne) != (a, e):
            shown += [("normalized actual", na), ("normalized expected", ne)]
        a, e = na, ne
    if a == e:
        return _result("matches_exactly", PASS, op, shown)
    return _result("matches_exactly", FAIL, op, shown, "MISMATCH")


def distinct_from(ctx: EvalContext, *, a: Operand, b: Operand) -> PredicateResult:
    """Separation of duties. PASS: a != b. FAIL: SAME_PRINCIPAL. UNDECIDABLE: missing value or
    not both strings."""
    shown = [_show(a), _show(b)]
    try:
        va, vb = _value(a), _value(b)
        if va is None or vb is None:
            raise _Undecidable(MISSING_VALUE)
        if not (_is_str(va) and _is_str(vb)):
            raise _Undecidable(WRONG_TYPE)
    except _Undecidable as u:
        return _result("distinct_from", UNDECIDABLE, "!=", shown, u.reason, u.detail)
    if va == vb:
        return _result("distinct_from", FAIL, "!=", shown, "SAME_PRINCIPAL")
    return _result("distinct_from", PASS, "!=", shown)


SCOPE_CHECKS = ("operation", "target", "limit")
# Predicates only the core may put in a contract (the loader injects them). A contract file that
# names one is refused, because they take the whole proposal as an argument.
CORE_ONLY_PREDICATES = frozenset({"within_task_scope"})


def _limit_problem(entry: ScopeEntry, params: Mapping[str, object]) -> str | None:
    """Why `params` is outside `entry`'s limits, or None when every limit holds."""
    for name, limit in entry.limits.items():
        value = params.get(name)
        if not _is_int(value):
            return f"params.{name} is missing or not an integer"
        if limit.max is not None and value > limit.max:
            return f"params.{name} {value:,} > max {limit.max:,}"
        if limit.exact is not None and value != limit.exact:
            return f"params.{name} {value:,} != exact {limit.exact:,}"
    return None


def within_task_scope(ctx: EvalContext, *, scope: EvidenceRecord, proposal: Operand,
                      check: Operand) -> PredicateResult:
    """Is the proposal inside the scope its task was declared with? `check` selects one step of
    three; each step narrows the entries of the one before, so a proposal passes `limit` only if
    a single entry matches its operation, its target and its limits together.

      operation: some write entry names the proposal's operation   FAIL OPERATION_NOT_IN_SCOPE
      target:    ... and lists its target_id                        FAIL TARGET_NOT_IN_SCOPE
      limit:     ... and every limit of that entry holds            FAIL OUTSIDE_LIMIT

    UNDECIDABLE: the scope record is missing or its stored text is not a valid scope with a
    matching hash, or the proposal operand is malformed."""
    shown = [_show(scope), _show(proposal), _show(check)]
    try:
        which = _value(check)
        if which not in SCOPE_CHECKS:
            raise _Undecidable(BAD_ARGUMENTS, f"unknown scope check {which!r}")
        rec = _found(scope)
        if rec.table != "task_scopes":
            raise _Undecidable(WRONG_TYPE, "expected a task_scopes record")
        text, digest = rec.row.get("scope_json"), rec.row.get("scope_sha256")
        try:
            parsed = parse_scope(text) if _is_str(text) else None
        except ScopeInvalid as exc:
            raise _Undecidable(INCONSISTENT_EVIDENCE, "the stored scope is not valid") from exc
        if parsed is None or canonical_json(parsed) != text or scope_sha256(parsed) != digest:
            raise _Undecidable(INCONSISTENT_EVIDENCE, "the stored scope does not match its hash")
        claim = _value(proposal)
        if not isinstance(claim, Mapping):
            raise _Undecidable(WRONG_TYPE, "the proposal operand is not an object")
        op, target, params = claim.get("op"), claim.get("target_id"), claim.get("params")
        if not (_is_str(op) and _is_str(target) and isinstance(params, Mapping)):
            raise _Undecidable(WRONG_TYPE, "the proposal operand lacks op, target_id or params")
    except _Undecidable as u:
        return _result("within_task_scope", UNDECIDABLE, "in task scope", shown, u.reason,
                       u.detail)
    operator = f"in task scope ({which})"
    entries = [e for e in parsed.writes if e.op == op]
    if not entries:
        return _result("within_task_scope", FAIL, operator, shown, "OPERATION_NOT_IN_SCOPE",
                       f"{op} is not a write this task may do")
    if which == "operation":
        return _result("within_task_scope", PASS, operator, shown)
    entries = [e for e in entries if target in e.targets]
    if not entries:
        return _result("within_task_scope", FAIL, operator, shown, "TARGET_NOT_IN_SCOPE",
                       f"{target} is not a target this task may {op}")
    if which == "target":
        return _result("within_task_scope", PASS, operator, shown)
    problems = [_limit_problem(e, params) for e in entries]
    if all(p is not None for p in problems):
        return _result("within_task_scope", FAIL, operator, shown, "OUTSIDE_LIMIT", problems[0])
    return _result("within_task_scope", PASS, operator, shown)


# ─────────────────────────────── Registry ─────────────────────────────────────────────────

_R, _V = ArgKind.RECORD, ArgKind.VALUE
_CLAIM, _TRUSTED, _CONST = Provenance.CLAIM, Provenance.TRUSTED, Provenance.CONST
_INT, _STR, _TS = frozenset({"int"}), frozenset({"str"}), frozenset({"timestamp"})
_SCALAR = frozenset({"int", "str"})

PREDICATES: Mapping[str, PredicateSpec] = {
    spec.name: spec
    for spec in (
        PredicateSpec("exists", exists, (ArgSpec("record", _R, _TRUSTED),)),
        PredicateSpec("belongs_to", belongs_to, (
            ArgSpec("child", _V, _TRUSTED, _STR),
            ArgSpec("parent", _V, _TRUSTED, _STR),
        ), same_type=("child", "parent")),
        PredicateSpec("within_amount", within_amount, (
            ArgSpec("amount", _V, _CLAIM, _INT),
            ArgSpec("limit", _V, _TRUSTED, _INT),
            ArgSpec("consumed", _V, _TRUSTED, _INT, required=False),
        )),
        PredicateSpec("authorized", authorized, (
            ArgSpec("actor", _R, _TRUSTED, record_tables=frozenset({"actors"}),
                    needs_permissions=True),
            ArgSpec("permission", _V, _CONST, _STR),
            ArgSpec("at", _V, _TRUSTED, _TS, required=False),
        )),
        PredicateSpec("current", current, (
            ArgSpec("expires_at", _V, _TRUSTED, _TS),
            ArgSpec("not_before", _V, _TRUSTED, _TS, required=False),
        )),
        PredicateSpec("unused", unused, (
            ArgSpec("record", _R, _TRUSTED, consumable_record=True),
        )),
        PredicateSpec("matches_exactly", matches_exactly, (
            ArgSpec("actual", _V, _CLAIM, _SCALAR),
            ArgSpec("expected", _V, _TRUSTED, _SCALAR),
            ArgSpec("normalize", _V, _CONST, _STR, required=False, const_values=NORMALIZE_MODES),
        ), same_type=("actual", "expected")),
        PredicateSpec("distinct_from", distinct_from, (
            ArgSpec("a", _V, _TRUSTED, _STR),
            ArgSpec("b", _V, _TRUSTED, _STR),
        ), same_type=("a", "b")),
        PredicateSpec("within_task_scope", within_task_scope, (
            ArgSpec("scope", _R, _TRUSTED, record_tables=frozenset({"task_scopes"})),
            ArgSpec("proposal", _V, _CLAIM, frozenset({"proposal"})),
            ArgSpec("check", _V, _CONST, _STR, const_values=frozenset(SCOPE_CHECKS)),
        )),
    )
}


def call_predicate(name: str, ctx: EvalContext,
                   args: Mapping[str, Operand | EvidenceRecord]) -> PredicateResult:
    """Run one predicate fail-closed: an unknown predicate, wrong arguments, an exception or a
    malformed return value all become UNDECIDABLE."""
    spec = _predicate_table(ctx).get(name)
    if spec is None:
        return PredicateResult(name, UNDECIDABLE, "?", (), UNKNOWN_PREDICATE)
    required = {a.name for a in spec.args if a.required}
    if not required <= set(args) or not set(args) <= spec.arg_names:
        return PredicateResult(name, UNDECIDABLE, "?", (), BAD_ARGUMENTS,
                               f"expected {sorted(spec.arg_names)}, got {sorted(args)}")
    try:
        result = spec.func(ctx, **args)
    except Exception as exc:  # a predicate bug must fail closed
        return PredicateResult(name, UNDECIDABLE, "?", (), PREDICATE_ERROR, type(exc).__name__)
    if not isinstance(result, PredicateResult) or result.outcome not in PredicateOutcome:
        return PredicateResult(name, UNDECIDABLE, "?", (), PREDICATE_ERROR, "bad result")
    return result
