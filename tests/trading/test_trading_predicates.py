"""The trading pack's predicates: exact integer arithmetic, with the boundary on each side and
the bounds that keep every product far below 2**63."""

from __future__ import annotations

import pytest

from anglers_guardrail.asec.predicates import EvalContext, Operand
from anglers_guardrail.domains.trading import bounds as B
from anglers_guardrail.domains.trading import predicates as P
from conftest import NOW

PASS, FAIL, UND = "PASS", "FAIL", "UNDECIDABLE"
CTX = EvalContext(NOW)


def v(value, path: str = "x") -> Operand:
    return Operand(path, value)


def outcome(result) -> tuple[str, str | None]:
    return str(result.outcome), result.reason_code


def band(price, reference, bps):
    return outcome(P.within_price_band(CTX, price=v(price), reference=v(reference),
                                       band_bps=v(bps)))


def notional(quantity, price, limit):
    return outcome(P.within_notional(CTX, quantity=v(quantity), price=v(price), limit=v(limit)))


def position(side, quantity, net=0, open_buy=0, open_sell=0, limit=200):
    return outcome(P.within_position_limit(
        CTX, side=v(side), quantity=v(quantity), net=v(net), open_buy=v(open_buy),
        open_sell=v(open_sell), limit=v(limit)))


# ── bounds: every product below stays far under 2**63 ──


def test_the_bounds_keep_every_product_below_the_signed_64_bit_limit() -> None:
    limit = 2**63 - 1
    assert B.MAX_ORDER_QTY * B.MAX_PRICE_MINOR <= B.MAX_NOTIONAL_MINOR < limit // 10
    assert limit // 10 > B.MAX_PRICE_MINOR * 10_000 * 2  # |price - ref| x 10,000
    assert limit // 10 > B.MAX_PRICE_MINOR * B.MAX_BAND_BPS  # reference x band
    assert limit // 10 > B.MAX_POSITION_QTY * 4


# ── within_price_band ──


@pytest.mark.parametrize(("price", "reference", "bps", "expected"), [
    (1_000_000, 1_000_000, 100, (PASS, None)),
    (1_010_000, 1_000_000, 100, (PASS, None)),  # exactly +1.00%
    (990_000, 1_000_000, 100, (PASS, None)),  # exactly -1.00%
    (1_010_001, 1_000_000, 100, (FAIL, "OUTSIDE_BAND")),
    (989_999, 1_000_000, 100, (FAIL, "OUTSIDE_BAND")),
    (1_000_001, 1_000_000, 0, (FAIL, "OUTSIDE_BAND")),
    (1_000_000, 1_000_000, 0, (PASS, None)),
    (0, 1_000_000, 10_000, (FAIL, "NON_POSITIVE")),
    (-5, 1_000_000, 10_000, (FAIL, "NON_POSITIVE")),
    (1, 1, 100, (PASS, None)),
    (2, 1, 100, (FAIL, "OUTSIDE_BAND")),
])
def test_within_price_band(price, reference, bps, expected) -> None:
    assert band(price, reference, bps) == expected


@pytest.mark.parametrize(("price", "reference", "bps"), [
    (None, 1, 1), (1, None, 1), (1, 1, None),
    ("1", 1, 1), (1.5, 1, 1), (True, 1, 1), (1, "1", 1), (1, 1, "1"),
    (1, 0, 1),  # a zero reference
    (1, -1, 1),
    (1, B.MAX_PRICE_MINOR + 1, 1),
    (B.MAX_PRICE_MINOR + 1, 1, 1),
    (1, 1, -1),
    (1, 1, B.MAX_BAND_BPS + 1),
    (2**63, 1, 1), (1, 2**63, 1), (1, 1, 2**63),
])
def test_within_price_band_is_undecidable_on_bad_operands(price, reference, bps) -> None:
    assert band(price, reference, bps)[0] == UND


def test_within_price_band_at_the_bounds() -> None:
    assert band(B.MAX_PRICE_MINOR, B.MAX_PRICE_MINOR, B.MAX_BAND_BPS) == (PASS, None)
    assert band(1, B.MAX_PRICE_MINOR, B.MAX_BAND_BPS) == (PASS, None)  # a 100% band reaches 1
    # 100% band: anything from 1 to 2x the reference passes, 2x + 1 does not
    assert band(2_000_000, 1_000_000, 10_000) == (PASS, None)
    assert band(2_000_001, 1_000_000, 10_000) == (FAIL, "OUTSIDE_BAND")


# ── within_notional ──


@pytest.mark.parametrize(("quantity", "price", "limit", "expected"), [
    (10, 100, 1_000, (PASS, None)),  # exactly the limit
    (10, 100, 999, (FAIL, "NOTIONAL_EXCEEDS_LIMIT")),
    (1, 1, 1, (PASS, None)),
    (2, 1, 1, (FAIL, "NOTIONAL_EXCEEDS_LIMIT")),
    (0, 100, 1_000, (FAIL, "NON_POSITIVE")),
    (10, 0, 1_000, (FAIL, "NON_POSITIVE")),
    (-1, 100, 1_000, (FAIL, "NON_POSITIVE")),
])
def test_within_notional(quantity, price, limit, expected) -> None:
    assert notional(quantity, price, limit) == expected


@pytest.mark.parametrize(("quantity", "price", "limit"), [
    (None, 1, 1), (1, None, 1), (1, 1, None), ("1", 1, 1), (1, 1.0, 1), (1, 1, True),
    (1, 1, 0), (1, 1, -1), (1, 1, B.MAX_NOTIONAL_MINOR + 1),
    (B.MAX_ORDER_QTY + 1, 1, 1), (1, B.MAX_PRICE_MINOR + 1, 1),
    (2**62, 4, 1), (2**63, 2**63, 1),
])
def test_within_notional_is_undecidable_on_bad_operands(quantity, price, limit) -> None:
    assert notional(quantity, price, limit)[0] == UND


def test_within_notional_at_the_largest_values_does_not_overflow() -> None:
    biggest = B.MAX_ORDER_QTY * B.MAX_PRICE_MINOR
    assert notional(B.MAX_ORDER_QTY, B.MAX_PRICE_MINOR, B.MAX_NOTIONAL_MINOR) == (PASS, None)
    assert biggest < 2**63
    assert notional(B.MAX_ORDER_QTY, B.MAX_PRICE_MINOR, biggest - 1) == \
        (FAIL, "NOTIONAL_EXCEEDS_LIMIT")


# ── within_position_limit ──


@pytest.mark.parametrize(("side", "quantity", "net", "open_buy", "open_sell", "expected"), [
    ("buy", 200, 0, 0, 0, (PASS, None)),  # exactly the limit
    ("buy", 201, 0, 0, 0, (FAIL, "POSITION_LIMIT")),
    ("buy", 100, 50, 50, 0, (PASS, None)),
    ("buy", 101, 50, 50, 0, (FAIL, "POSITION_LIMIT")),
    ("buy", 150, 0, 60, 0, (FAIL, "POSITION_LIMIT")),
    ("buy", 1, -100, 0, 0, (PASS, None)),
    ("buy", 300, -100, 0, 0, (PASS, None)),  # buying back a short
    ("buy", 301, -100, 0, 0, (FAIL, "POSITION_LIMIT")),
    ("buy", 100, 0, 0, 500, (PASS, None)),  # open sells do not count against a buy
    ("sell", 200, 0, 0, 0, (PASS, None)),
    ("sell", 201, 0, 0, 0, (FAIL, "POSITION_LIMIT")),
    ("sell", 100, -50, 0, 50, (PASS, None)),
    ("sell", 101, -50, 0, 50, (FAIL, "POSITION_LIMIT")),
    ("sell", 300, 100, 0, 0, (PASS, None)),  # selling out of a long
    ("sell", 301, 100, 0, 0, (FAIL, "POSITION_LIMIT")),
    ("sell", 100, 0, 500, 0, (PASS, None)),  # open buys do not count against a sell
    ("buy", 0, 0, 0, 0, (FAIL, "NON_POSITIVE")),
    ("sell", -5, 0, 0, 0, (FAIL, "NON_POSITIVE")),
])
def test_within_position_limit(side, quantity, net, open_buy, open_sell, expected) -> None:
    assert position(side, quantity, net, open_buy, open_sell) == expected


@pytest.mark.parametrize(("side", "expected"), [
    ("BUY", "UNKNOWN_SIDE"), ("Buy", "UNKNOWN_SIDE"), ("short", "UNKNOWN_SIDE"),
    ("", "UNKNOWN_SIDE"), (" buy", "UNKNOWN_SIDE"), (1, "UNKNOWN_SIDE"), (True, "UNKNOWN_SIDE"),
])
def test_an_unknown_side_is_undecidable(side, expected) -> None:
    result = position(side, 1)
    assert result == (UND, expected)


@pytest.mark.parametrize("kwargs", [
    {"quantity": None}, {"quantity": "5"}, {"quantity": 5.0}, {"net": None}, {"open_buy": None},
    {"open_sell": None}, {"limit": None}, {"limit": 0}, {"limit": -1},
    {"open_buy": -1}, {"open_sell": -1},
    {"limit": B.MAX_POSITION_QTY + 1}, {"net": B.MAX_POSITION_QTY + 1},
    {"net": -B.MAX_POSITION_QTY - 1}, {"open_buy": B.MAX_POSITION_QTY + 1},
    {"quantity": B.MAX_ORDER_QTY + 1}, {"net": 2**63}, {"quantity": 2**63},
])
def test_position_limit_is_undecidable_on_bad_operands(kwargs) -> None:
    args = {"quantity": 1, "net": 0, "open_buy": 0, "open_sell": 0, "limit": 200} | kwargs
    assert position("buy", **args)[0] == UND


def test_position_limit_missing_side_is_undecidable() -> None:
    result = P.within_position_limit(CTX, side=v(None), quantity=v(1), net=v(0), open_buy=v(0),
                                     open_sell=v(0), limit=v(200))
    assert outcome(result)[0] == UND


def test_position_limit_at_the_bounds() -> None:
    top = B.MAX_POSITION_QTY
    assert position("buy", 1, net=top - 1, limit=top) == (PASS, None)
    assert position("buy", 2, net=top - 1, limit=top) == (FAIL, "POSITION_LIMIT")
    assert position("sell", 1, net=-(top - 1), limit=top) == (PASS, None)
    assert position("sell", 2, net=-(top - 1), limit=top) == (FAIL, "POSITION_LIMIT")


def test_every_predicate_is_registered_once() -> None:
    names = [spec.name for spec in P.PREDICATES]
    assert names == ["within_price_band", "within_notional", "within_position_limit"]
