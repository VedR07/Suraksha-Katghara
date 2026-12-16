"""The trading pack's own predicates: pure integer arithmetic over trusted records and the
proposal's claimed values. No floating point, no rounding: every comparison is exact.

Each one refuses to compute (UNDECIDABLE, so the proposal is blocked) when an operand is missing,
is not an integer, or lies outside the bounds in bounds.py.
"""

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
from anglers_guardrail.domains.trading.bounds import (
    MAX_BAND_BPS,
    MAX_NOTIONAL_MINOR,
    MAX_ORDER_QTY,
    MAX_POSITION_QTY,
    MAX_PRICE_MINOR,
)

OUT_OF_BOUNDS = "OUT_OF_BOUNDS"
SIDES = ("buy", "sell")


def _ints(**named: Operand) -> dict[str, int]:
    """The integer value of each operand, or _Undecidable."""
    out: dict[str, int] = {}
    for name, operand in named.items():
        value = _value(operand)
        if value is None:
            raise _Undecidable(MISSING_VALUE, f"{name} is missing")
        if not _is_int(value):
            raise _Undecidable(WRONG_TYPE, f"{name} is not an integer")
        out[name] = value
    return out


def _within(name: str, value: int, low: int, high: int) -> None:
    if not low <= value <= high:
        raise _Undecidable(OUT_OF_BOUNDS, f"{name} is outside [{low:,}, {high:,}]")


def within_price_band(ctx: EvalContext, *, price: Operand, reference: Operand,
                      band_bps: Operand) -> PredicateResult:
    """PASS: |price - reference| x 10,000 <= reference x band_bps (exact, in integers).
    FAIL: NON_POSITIVE (price < 1) or OUTSIDE_BAND. UNDECIDABLE: a missing, non-integer or
    out-of-bounds operand."""
    shown = [_show(price), _show(reference), _show(band_bps)]
    op = "|price - reference| <= reference x band"
    try:
        v = _ints(price=price, reference=reference, band_bps=band_bps)
        _within("reference", v["reference"], 1, MAX_PRICE_MINOR)
        _within("band_bps", v["band_bps"], 0, MAX_BAND_BPS)
        _within("price", v["price"], -MAX_PRICE_MINOR, MAX_PRICE_MINOR)
    except _Undecidable as u:
        return _result("within_price_band", UNDECIDABLE, op, shown, u.reason, u.detail)
    if v["price"] < 1:
        return _result("within_price_band", FAIL, op, shown, "NON_POSITIVE")
    away = abs(v["price"] - v["reference"]) * 10_000
    shown.append(("deviation_bps", away // v["reference"]))
    if away > v["reference"] * v["band_bps"]:
        return _result("within_price_band", FAIL, op, shown, "OUTSIDE_BAND",
                       f"{away // v['reference']:,} bps away; the band is {v['band_bps']:,} bps")
    return _result("within_price_band", PASS, op, shown)


def within_notional(ctx: EvalContext, *, quantity: Operand, price: Operand,
                    limit: Operand) -> PredicateResult:
    """PASS: quantity x price <= limit. FAIL: NON_POSITIVE or NOTIONAL_EXCEEDS_LIMIT.
    UNDECIDABLE: a missing, non-integer or out-of-bounds operand."""
    shown = [_show(quantity), _show(price), _show(limit)]
    op = "quantity x price <= limit"
    try:
        v = _ints(quantity=quantity, price=price, limit=limit)
        _within("limit", v["limit"], 1, MAX_NOTIONAL_MINOR)
        _within("quantity", v["quantity"], -MAX_ORDER_QTY, MAX_ORDER_QTY)
        _within("price", v["price"], -MAX_PRICE_MINOR, MAX_PRICE_MINOR)
    except _Undecidable as u:
        return _result("within_notional", UNDECIDABLE, op, shown, u.reason, u.detail)
    if v["quantity"] < 1 or v["price"] < 1:
        return _result("within_notional", FAIL, op, shown, "NON_POSITIVE")
    notional = v["quantity"] * v["price"]
    shown.append(("notional", notional))
    if notional > v["limit"]:
        return _result("within_notional", FAIL, op, shown, "NOTIONAL_EXCEEDS_LIMIT",
                       f"{notional:,} > {v['limit']:,}")
    return _result("within_notional", PASS, op, shown)


def within_position_limit(ctx: EvalContext, *, side: Operand, quantity: Operand,
                          net: Operand, open_buy: Operand, open_sell: Operand,
                          limit: Operand) -> PredicateResult:
    """The position the order would leave, counting what is already open on the same side.
    buy:  net + open_buy + quantity       must be <= limit
    sell: net - open_sell - quantity      must be >= -limit
    FAIL: NON_POSITIVE or POSITION_LIMIT. UNDECIDABLE: an unknown side, or a missing,
    non-integer, negative (open totals, limit) or out-of-bounds operand."""
    shown = [_show(side), _show(quantity), _show(net), _show(open_buy), _show(open_sell),
             _show(limit)]
    op = "resulting position within limit"
    try:
        s = _value(side)
        if s is None:
            raise _Undecidable(MISSING_VALUE, "side is missing")
        if not _is_str(s) or s not in SIDES:
            raise _Undecidable("UNKNOWN_SIDE", f"side {s!r} is not buy or sell")
        v = _ints(quantity=quantity, net=net, open_buy=open_buy, open_sell=open_sell,
                  limit=limit)
        _within("limit", v["limit"], 1, MAX_POSITION_QTY)
        _within("net", v["net"], -MAX_POSITION_QTY, MAX_POSITION_QTY)
        _within("open_buy", v["open_buy"], 0, MAX_POSITION_QTY)
        _within("open_sell", v["open_sell"], 0, MAX_POSITION_QTY)
        _within("quantity", v["quantity"], -MAX_ORDER_QTY, MAX_ORDER_QTY)
    except _Undecidable as u:
        return _result("within_position_limit", UNDECIDABLE, op, shown, u.reason, u.detail)
    if v["quantity"] < 1:
        return _result("within_position_limit", FAIL, op, shown, "NON_POSITIVE")
    if s == "buy":
        result = v["net"] + v["open_buy"] + v["quantity"]
        shown.append(("resulting_long", result))
        if result > v["limit"]:
            return _result("within_position_limit", FAIL, op, shown, "POSITION_LIMIT",
                           f"{result:,} > {v['limit']:,}")
    else:
        result = v["net"] - v["open_sell"] - v["quantity"]
        shown.append(("resulting_short", result))
        if result < -v["limit"]:
            return _result("within_position_limit", FAIL, op, shown, "POSITION_LIMIT",
                           f"{result:,} < -{v['limit']:,}")
    return _result("within_position_limit", PASS, op, shown)


PREDICATES = (
    PredicateSpec("within_price_band", within_price_band, (
        ArgSpec("price", ArgKind.VALUE, Provenance.CLAIM, frozenset({"int"})),
        ArgSpec("reference", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
        ArgSpec("band_bps", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
    )),
    PredicateSpec("within_notional", within_notional, (
        ArgSpec("quantity", ArgKind.VALUE, Provenance.CLAIM, frozenset({"int"})),
        ArgSpec("price", ArgKind.VALUE, Provenance.CLAIM, frozenset({"int"})),
        ArgSpec("limit", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
    )),
    PredicateSpec("within_position_limit", within_position_limit, (
        ArgSpec("side", ArgKind.VALUE, Provenance.CLAIM, frozenset({"str"})),
        ArgSpec("quantity", ArgKind.VALUE, Provenance.CLAIM, frozenset({"int"})),
        ArgSpec("net", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
        ArgSpec("open_buy", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
        ArgSpec("open_sell", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
        ArgSpec("limit", ArgKind.VALUE, Provenance.TRUSTED, frozenset({"int"})),
    )),
)
