"""The e-commerce pack's own predicates."""

from __future__ import annotations

from anglers_guardrail.asec.predicates import (
    FAIL,
    MISSING_VALUE,
    PASS,
    UNDECIDABLE,
    WRONG_TYPE,
    ArgKind,
    ArgSpec,
    EvalContext,
    Operand,
    PredicateResult,
    PredicateSpec,
    Provenance,
    _is_int,
    _is_str,
    _result,
    _show,
    _Undecidable,
    _value,
)

AMOUNT_MODES = ("max", "exact")


def within_approved_amount(ctx: EvalContext, *, amount: Operand, limit: Operand,
                           mode: Operand) -> PredicateResult:
    """The approval's amount rule. mode 'max': 1 <= amount <= limit. mode 'exact': amount ==
    limit. FAIL: NON_POSITIVE, EXCEEDS_LIMIT, NOT_THE_APPROVED_AMOUNT. UNDECIDABLE: a missing or
    non-int amount or limit, or a mode that is not 'max' or 'exact' (unknown means refuse)."""
    shown = [_show(amount), _show(limit), _show(mode)]
    try:
        a, lim, m = _value(amount), _value(limit), _value(mode)
        if a is None or lim is None or m is None:
            raise _Undecidable(MISSING_VALUE)
        if not (_is_int(a) and _is_int(lim) and _is_str(m)):
            raise _Undecidable(WRONG_TYPE)
        if m not in AMOUNT_MODES:
            raise _Undecidable("UNKNOWN_AMOUNT_MODE", f"amount mode {m!r} is not understood")
        if lim <= 0:
            raise _Undecidable("INCONSISTENT_EVIDENCE", "the approved amount is not positive")
    except _Undecidable as u:
        return _result("within_approved_amount", UNDECIDABLE, "amount vs approval", shown,
                       u.reason, u.detail)
    if a <= 0:
        return _result("within_approved_amount", FAIL, "amount vs approval", shown, "NON_POSITIVE")
    if m == "exact":
        if a != lim:
            return _result("within_approved_amount", FAIL, "amount == approved", shown,
                           "NOT_THE_APPROVED_AMOUNT", f"{a:,} != {lim:,}")
        return _result("within_approved_amount", PASS, "amount == approved", shown)
    if a > lim:
        return _result("within_approved_amount", FAIL, "amount <= approved", shown,
                       "EXCEEDS_LIMIT", f"{a:,} > {lim:,}")
    return _result("within_approved_amount", PASS, "amount <= approved", shown)


PREDICATES = (
    PredicateSpec("within_approved_amount", within_approved_amount, (
        ArgSpec("amount", ArgKind.VALUE, Provenance.CLAIM, frozenset({"int"})),
        ArgSpec("limit", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
        ArgSpec("mode", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"str"})),
    )),
)
