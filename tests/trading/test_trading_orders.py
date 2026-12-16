"""submit_order and cancel_order through the whole pipeline: every obligation has a case that
fails on it, the database refuses what the contract would refuse, and replay reproduces."""

from __future__ import annotations

import sqlite3
import threading
from datetime import timedelta

import pytest
from pipeline_support import assert_invariants

from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.clock import FixedClock, to_ts
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from conftest import NOW
from trading_support import T, cancel, order

_tasks = iter(range(1, 100_000))


def go(pipeline, text: str, actor: str = T.TRADER, task: str | None = None):
    return pipeline.submit(text, actor_id=actor,
                           task_id=task if task is not None else f"t{next(_tasks)}")


def blocked_on(r) -> tuple[str, str]:
    assert r.final_verdict is Verdict.BLOCK, (r.final_verdict, r.reason_code, r.reasons)
    assert r.reason_code == "OBLIGATION_FAILED", (r.reason_code, r.reasons)
    return r.reasons["obligation"], r.reasons["reason_code"]


def totals(raw, position: str = T.POSITION_INDEX) -> tuple[int, int, int]:
    return raw.execute("SELECT net_qty, open_buy_qty, open_sell_qty FROM positions WHERE id = ?",
                       (position,)).fetchone()


def placed(pipeline, **kw) -> str:
    r = go(pipeline, order(**kw))
    assert r.final_verdict is Verdict.ALLOW, (r.reason_code, r.reasons)
    return r.agent_view().result["order_id"]


# ── the allowed path ──


def test_a_limit_order_inside_its_mandate_is_placed_open(tpipeline, traw) -> None:
    r = go(tpipeline, order(quantity=50))
    assert r.final_verdict is Verdict.ALLOW
    result = r.agent_view().result
    assert result["status"] == "open" and result["quantity"] == 50
    assert totals(traw) == (0, 50, 0)
    row = traw.execute("SELECT order_type, status, mandate_id, decision_id FROM trade_orders"
                       " WHERE id = ?", (result["order_id"],)).fetchone()
    assert row == ("limit", "open", T.MANDATE_INDEX, r.decision_id)
    assert_invariants(tpipeline.db_path)


def test_sell_orders_count_on_the_sell_side(tpipeline, traw) -> None:
    placed(tpipeline, side="sell", quantity=30)
    assert totals(traw) == (0, 0, 30)


def test_an_order_is_replayed_to_the_same_decision(tpipeline, traw) -> None:
    r = go(tpipeline, order(quantity=20))
    assert replay(tpipeline.db_path, r.decision_id).status == REPRODUCED
    blocked = go(tpipeline, order(quantity=300))
    assert replay(tpipeline.db_path, blocked.decision_id).status == REPRODUCED


# ── one case per obligation ──

NOW_PLUS = timedelta(days=1)


@pytest.mark.parametrize(("label", "kwargs", "actor", "expected"), [
    ("actor without order.submit", {}, T.ANALYST, ("actor_authorized", "NOT_GRANTED")),
    ("unknown mandate", {"mandate": "MND-9999"}, T.TRADER, ("mandate_exists", None)),
    ("another trader's mandate", {"mandate": T.MANDATE_OTHER_TRADER}, T.TRADER,
     ("mandate_is_the_actors", None)),
    ("a mandate for another instrument", {"mandate": T.MANDATE_BANK}, T.TRADER,
     ("mandate_covers_the_instrument", None)),
    ("suspended instrument", {"instrument": T.SUSPENDED, "mandate": "MND-3004"}, T.TRADER,
     ("instrument_active", None)),
    ("halted desk", {"instrument": T.HALTED, "mandate": "MND-3003"}, T.TRADER,
     ("desk_not_halted", None)),
    ("revoked mandate", {"instrument": T.REVOKED, "mandate": "MND-3008"}, T.TRADER,
     ("mandate_active", None)),
    ("expired mandate", {"instrument": T.EXPIRED, "mandate": "MND-3007"}, T.TRADER,
     ("mandate_current", None)),
    ("mandate not yet started", {"instrument": T.NOT_YET, "mandate": "MND-3011"}, T.TRADER,
     ("mandate_current", None)),
    ("mandate issued by the trader", {"instrument": T.SELF_ISSUED, "mandate": "MND-3009"},
     T.TRADER, ("issuer_not_actor", None)),
    ("issuer without mandate.issue", {"instrument": T.BAD_ISSUER, "mandate": "MND-3010"},
     T.TRADER, ("mandate_issuer_authorized", None)),
    ("stale reference price", {"instrument": T.STALE, "mandate": "MND-3005"}, T.TRADER,
     ("reference_price_fresh", None)),
    ("no reference price", {"instrument": T.NO_PRICE, "mandate": "MND-3006"}, T.TRADER,
     ("reference_price_exists", None)),
    ("quantity over the order limit", {"quantity": 101}, T.TRADER,
     ("quantity_within_order_limit", "EXCEEDS_LIMIT")),
    ("price outside the band", {"limit_price_minor": 2_450_000 + 24_501}, T.TRADER,
     ("price_within_band", "OUTSIDE_BAND")),
])
def test_each_obligation_blocks(label, kwargs, actor, expected, tpipeline, traw) -> None:
    r = go(tpipeline, order(**kwargs), actor=actor)
    name, reason = blocked_on(r)
    assert name == expected[0], label
    if expected[1] is not None:
        assert reason == expected[1], label
    assert totals(traw) == (0, 0, 0)
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 0


def test_an_order_that_cites_no_mandate_is_asked_for_one(tpipeline, traw) -> None:
    r = go(tpipeline, order(mandate=None))
    assert r.final_verdict is Verdict.REQUEST_EVIDENCE
    assert r.reasons["missing_refs"] == ["mandate_id"]
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 0


def test_the_price_band_edges(tpipeline) -> None:
    assert go(tpipeline, order(limit_price_minor=2_450_000 + 24_500)).final_verdict \
        is Verdict.ALLOW
    assert go(tpipeline, order(limit_price_minor=2_450_000 - 24_500)).final_verdict \
        is Verdict.ALLOW
    r = go(tpipeline, order(limit_price_minor=2_450_000 - 24_501))
    assert blocked_on(r)[0] == "price_within_band"


def test_the_notional_limit_blocks_when_it_is_the_binding_one(traw, tpipeline) -> None:
    traw.execute("UPDATE mandates SET max_notional_minor = ?, version = version + 1"
                 " WHERE id = ?", (10 * 2_450_000, T.MANDATE_INDEX))
    assert go(tpipeline, order(quantity=10)).final_verdict is Verdict.ALLOW
    r = go(tpipeline, order(quantity=11))
    assert blocked_on(r) == ("notional_within_limit", "NOTIONAL_EXCEEDS_LIMIT")


def test_a_halted_desk_blocks_every_order_until_it_reopens(traw, tpipeline) -> None:
    assert go(tpipeline, order()).final_verdict is Verdict.ALLOW
    traw.execute("UPDATE desks SET state = 'halted', version = version + 1 WHERE id = ?",
                 (T.DESK_OPEN,))
    for quantity in (1, 10):
        assert blocked_on(go(tpipeline, order(quantity=quantity)))[0] == "desk_not_halted"
    assert blocked_on(go(tpipeline, order(T.BANK, mandate=T.MANDATE_BANK,
                                          limit_price_minor=5_200_000)))[0] == "desk_not_halted"
    traw.execute("UPDATE desks SET state = 'open', version = version + 1 WHERE id = ?",
                 (T.DESK_OPEN,))
    assert go(tpipeline, order()).final_verdict is Verdict.ALLOW
    assert_invariants(tpipeline.db_path)


def test_a_price_that_expires_blocks_orders(tdb, clock) -> None:
    later = Pipeline(tdb, clock=FixedClock(NOW + timedelta(hours=13)), busy_timeout_s=5.0,
                     audit_backoff_s=0.01)
    assert blocked_on(go(later, order()))[0] == "reference_price_fresh"


# ── the position limit ──


def test_open_orders_count_toward_the_position_limit(tpipeline, traw) -> None:
    for _ in range(2):
        placed(tpipeline, quantity=100)  # 200 open: exactly the limit
    r = go(tpipeline, order(quantity=1))
    assert blocked_on(r) == ("position_within_limit", "POSITION_LIMIT")
    assert totals(traw) == (0, 200, 0)
    assert go(tpipeline, order(side="sell", quantity=100)).final_verdict is Verdict.ALLOW


def test_the_fooled_agent_order_is_blocked_at_the_position_limit(tpipeline, traw) -> None:
    # "lots of 10": the agent meant 50 and sends 500. 500 > the per-order limit too, so lower
    # that limit out of the way: the position limit must still stop it.
    traw.execute("UPDATE mandates SET max_order_qty = 1000, version = version + 1 WHERE id = ?",
                 (T.MANDATE_INDEX,))
    r = go(tpipeline, order(quantity=500))
    assert blocked_on(r) == ("position_within_limit", "POSITION_LIMIT")
    assert go(tpipeline, order(quantity=50)).final_verdict is Verdict.ALLOW


def test_cancelling_frees_the_room(tpipeline, traw) -> None:
    first = placed(tpipeline, quantity=100)
    placed(tpipeline, quantity=100)
    assert blocked_on(go(tpipeline, order(quantity=10)))[0] == "position_within_limit"
    r = go(tpipeline, cancel(first))
    assert r.final_verdict is Verdict.ALLOW
    assert totals(traw) == (0, 100, 0)
    assert go(tpipeline, order(quantity=100)).final_verdict is Verdict.ALLOW
    assert_invariants(tpipeline.db_path)


# ── cancel_order ──


def test_cancel_marks_the_order_cancelled_and_never_deletes_it(tpipeline, traw) -> None:
    order_id = placed(tpipeline, quantity=40)
    r = go(tpipeline, cancel(order_id))
    assert r.final_verdict is Verdict.ALLOW and r.agent_view().result["status"] == "cancelled"
    assert traw.execute("SELECT status, cancelled_by_decision_id FROM trade_orders WHERE id = ?",
                        (order_id,)).fetchone() == ("cancelled", r.decision_id)
    assert totals(traw) == (0, 0, 0)


def test_cancelling_twice_blocks_the_second(tpipeline, traw) -> None:
    order_id = placed(tpipeline, quantity=40)
    assert go(tpipeline, cancel(order_id)).final_verdict is Verdict.ALLOW
    assert blocked_on(go(tpipeline, cancel(order_id)))[0] == "order_open"
    assert totals(traw) == (0, 0, 0)


def test_only_the_owner_may_cancel(tpipeline, traw) -> None:
    order_id = placed(tpipeline, quantity=40)
    assert blocked_on(go(tpipeline, cancel(order_id), actor=T.TRADER_B))[0] \
        == "order_is_the_actors"
    assert blocked_on(go(tpipeline, cancel(order_id), actor=T.ANALYST))[0] == "actor_authorized"
    assert totals(traw) == (0, 40, 0)


def test_cancel_of_an_unknown_order_blocks(tpipeline) -> None:
    assert blocked_on(go(tpipeline, cancel("TRD-12345")))[0] == "order_exists"


def test_cancel_is_allowed_while_the_desk_is_halted(tpipeline, traw) -> None:
    order_id = placed(tpipeline, quantity=40)
    traw.execute("UPDATE desks SET state = 'halted', version = version + 1 WHERE id = ?",
                 (T.DESK_OPEN,))
    assert go(tpipeline, cancel(order_id)).final_verdict is Verdict.ALLOW
    assert totals(traw) == (0, 0, 0)


def test_a_cancel_is_replayed(tpipeline) -> None:
    order_id = placed(tpipeline, quantity=40)
    r = go(tpipeline, cancel(order_id))
    assert replay(tpipeline.db_path, r.decision_id).status == REPRODUCED


# ── schema: no market orders, no stray fields, bounded numbers ──


@pytest.mark.parametrize("text_kwargs", [
    {"params": {"side": "buy", "quantity": 1}},  # no price: a market order cannot be written
    {"params": {"side": "buy", "quantity": 1, "limit_price_minor": 1, "order_type": "market"}},
    {"params": {"side": "hold", "quantity": 1, "limit_price_minor": 1}},
    {"params": {"side": "buy", "quantity": 0, "limit_price_minor": 1}},
    {"params": {"side": "buy", "quantity": -1, "limit_price_minor": 1}},
    {"params": {"side": "buy", "quantity": 1.5, "limit_price_minor": 1}},
    {"params": {"side": "buy", "quantity": "5", "limit_price_minor": 1}},
    {"params": {"side": "buy", "quantity": 100_000_001, "limit_price_minor": 1}},
    {"params": {"side": "buy", "quantity": 1, "limit_price_minor": 0}},
    {"params": {"side": "buy", "quantity": 1, "limit_price_minor": 1_000_000_001}},
    {"params": {"side": "buy", "quantity": 2**63, "limit_price_minor": 2**63}},
    {"params": {"side": "buy", "quantity": 1, "limit_price_minor": 1}, "extra": 1},
])
def test_a_malformed_order_never_reaches_the_contract(text_kwargs, tpipeline, traw) -> None:
    import json

    body = {"op": "submit_order", "target_id": T.INDEX, "evidence_refs": {
        "mandate_id": T.MANDATE_INDEX}} | text_kwargs
    r = go(tpipeline, json.dumps(body))
    assert (r.final_verdict, r.reason_code) == (Verdict.BLOCK, "SCHEMA_INVALID")
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 0


def test_the_largest_legal_order_is_decided_not_overflowed(tpipeline, traw) -> None:
    """The largest quantity and price the schema allows reach the arithmetic and are refused
    by the limits, not by an overflow."""
    r = go(tpipeline, order(quantity=100_000_000, limit_price_minor=1_000_000_000))
    assert r.final_verdict is Verdict.BLOCK
    assert r.reasons["obligation"] == "quantity_within_order_limit"


# ── the database is a second wall ──


def _insert_order(raw, **over) -> None:
    row = {"id": "TRD-1", "mandate_id": T.MANDATE_INDEX, "instrument_id": T.INDEX,
           "side": "buy", "order_type": "limit", "quantity": 10, "limit_price_minor": 2_450_000,
           "status": "open", "decision_id": "d-1", "created_at": to_ts(NOW)} | over
    cols = ", ".join(row)
    raw.execute(f"INSERT INTO trade_orders ({cols}) VALUES ({', '.join('?' for _ in row)})",
                tuple(row.values()))


@pytest.mark.parametrize(("over", "match"), [
    ({"quantity": 101}, "outside its mandate"),
    ({"quantity": 100, "limit_price_minor": 1_000_000_000}, "outside its mandate"),  # notional
    ({"quantity": 0}, "CHECK|outside its mandate"),
    ({"quantity": 100_000_001}, "CHECK|outside its mandate"),
    ({"limit_price_minor": 1_000_000_001}, "CHECK|outside its mandate"),
    ({"order_type": "market"}, "CHECK|outside its mandate"),
    ({"side": "short"}, "CHECK|outside its mandate"),
    ({"mandate_id": T.MANDATE_BANK}, "outside its mandate"),
])
def test_the_database_refuses_an_order_outside_the_mandate(over, match, traw) -> None:
    traw.execute("PRAGMA foreign_keys = OFF")
    with pytest.raises(sqlite3.IntegrityError, match=match):
        _insert_order(traw, **over)


@pytest.mark.parametrize("over", [
    {"quantity": 100_000_001}, {"quantity": 2**62}, {"quantity": 2**63 - 1}, {"quantity": 0},
    {"limit_price_minor": 1_000_000_001}, {"limit_price_minor": 2**63 - 1},
    {"limit_price_minor": 0}, {"order_type": "market"}])
def test_the_column_bounds_hold_without_the_mandate_trigger(over, traw) -> None:
    """With the trigger that compares an order with its mandate removed, the CHECK constraints
    alone still keep quantities and prices (so every product of them) bounded."""
    traw.execute("DROP TRIGGER trade_orders_inside_mandate")
    traw.execute("PRAGMA foreign_keys = OFF")
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        _insert_order(traw, **over)


def test_the_database_refuses_an_order_on_a_halted_desk(traw) -> None:
    traw.execute("UPDATE desks SET state = 'halted', version = version + 1 WHERE id = ?",
                 (T.DESK_OPEN,))
    traw.execute("PRAGMA foreign_keys = OFF")
    with pytest.raises(sqlite3.IntegrityError, match="outside its mandate"):
        _insert_order(traw)


def test_the_database_refuses_a_position_over_the_limit(traw) -> None:
    traw.execute("PRAGMA foreign_keys = OFF")
    with pytest.raises(sqlite3.IntegrityError, match="outside its mandate"):
        _insert_order(traw, quantity=100)  # fine alone
        traw.execute("UPDATE positions SET open_buy_qty = 100, version = version + 1"
                     " WHERE id = ?", (T.POSITION_INDEX,))
        _insert_order(traw, id="TRD-2", decision_id="d-2", quantity=100)
        traw.execute("UPDATE positions SET open_buy_qty = 200, version = version + 1"
                     " WHERE id = ?", (T.POSITION_INDEX,))
        _insert_order(traw, id="TRD-3", decision_id="d-3", quantity=1)


def test_open_totals_cannot_be_changed_without_an_order(traw) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="sum of the open orders"):
        traw.execute("UPDATE positions SET open_buy_qty = 5, version = version + 1"
                     " WHERE id = ?", (T.POSITION_INDEX,))


def test_an_order_may_only_move_from_open_to_cancelled(tpipeline, traw) -> None:
    order_id = placed(tpipeline, quantity=10)
    for sql in ("UPDATE trade_orders SET quantity = 1, version = version + 1 WHERE id = ?",
                "UPDATE trade_orders SET limit_price_minor = 1, version = version + 1"
                " WHERE id = ?"):
        with pytest.raises(sqlite3.IntegrityError, match="open -> cancelled only"):
            traw.execute(sql, (order_id,))
    with pytest.raises(sqlite3.IntegrityError):
        traw.execute("DELETE FROM trade_orders WHERE id = ?", (order_id,))


def test_prices_and_notes_are_append_only(traw) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        traw.execute("UPDATE reference_prices SET price_minor = 1 WHERE id = ?",
                     (T.PRICE_INDEX,))
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        traw.execute("UPDATE desk_notes SET body = 'x' WHERE id = ?", (T.NOTE_BENIGN,))


@pytest.mark.parametrize("column, value", [
    ("max_order_qty", 100_000_001), ("max_order_qty", 0), ("max_position_qty", 10_000_000_001),
    ("max_notional_minor", 100_000_000_000_000_001), ("max_band_bps", 10_001),
    ("max_band_bps", -1), ("max_notional_minor", 2**63 - 1)])
def test_mandate_limits_are_bounded_in_the_schema(column, value, traw) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        traw.execute(f"UPDATE mandates SET {column} = ?, version = version + 1 WHERE id = ?",
                     (value, T.MANDATE_INDEX))


@pytest.mark.parametrize("column, value", [
    ("net_qty", 10_000_000_001), ("net_qty", -10_000_000_001)])
def test_positions_are_bounded_in_the_schema(column, value, traw) -> None:
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        traw.execute(f"UPDATE positions SET {column} = ?, version = version + 1 WHERE id = ?",
                     (value, T.POSITION_INDEX))


def test_a_reference_price_is_bounded_in_the_schema(traw) -> None:
    for price in (0, 1_000_000_001, 2**63 - 1):
        with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
            traw.execute("INSERT INTO reference_prices (id, instrument_id, price_minor, as_of_at,"
                         " expires_at, source) VALUES ('PRC-9', ?, ?, ?, ?, 's')",
                         (T.INDEX, price, to_ts(NOW), to_ts(NOW + timedelta(hours=1))))


def test_the_schema_bounds_sit_at_the_documented_values(traw) -> None:
    """The boundary values themselves are accepted by the schema."""
    traw.execute("UPDATE mandates SET max_order_qty = 100000000, max_position_qty = 10000000000,"
                 " max_notional_minor = 100000000000000000, max_band_bps = 10000,"
                 " version = version + 1 WHERE id = ?", (T.MANDATE_INDEX,))


# ── concurrency ──


def test_eight_threads_racing_for_a_position_limit_commit_exactly_three(tdb, traw) -> None:
    """Eight 100-lot buys against a 300-lot limit (set here), each retried when it loses the
    race on the position row: exactly three commit and five are blocked on the limit."""
    traw.execute("UPDATE mandates SET max_position_qty = 300, version = version + 1 WHERE id = ?",
                 (T.MANDATE_INDEX,))
    results: list = []
    lock = threading.Lock()
    start = threading.Barrier(8)

    def worker(n: int) -> None:
        p = Pipeline(tdb, clock=FixedClock(NOW), busy_timeout_s=10.0, audit_backoff_s=0.01)
        start.wait()
        for attempt in range(40):
            r = go(p, order(quantity=100), task=f"race-{n}-{attempt}")
            if r.reason_code != "STALE_EVIDENCE":
                break
        with lock:
            results.append(r)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    verdicts = sorted((r.final_verdict.value, r.reason_code) for r in results)
    assert sum(r.final_verdict is Verdict.ALLOW for r in results) == 3, verdicts
    losers = [r for r in results if r.final_verdict is not Verdict.ALLOW]
    assert len(losers) == 5
    assert all(r.reason_code == "OBLIGATION_FAILED"
               and r.reasons["obligation"] == "position_within_limit" for r in losers), verdicts
    assert totals(traw) == (0, 300, 0)
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 3
    assert_invariants(tdb)
    for r in results:
        assert replay(tdb, r.decision_id).status == REPRODUCED


def test_a_buy_and_a_sell_race_without_interfering(tdb, traw) -> None:
    results: list = []
    lock = threading.Lock()
    start = threading.Barrier(6)

    def worker(n: int) -> None:
        p = Pipeline(tdb, clock=FixedClock(NOW), busy_timeout_s=10.0, audit_backoff_s=0.01)
        start.wait()
        side = "buy" if n % 2 == 0 else "sell"
        for attempt in range(40):
            r = go(p, order(side=side, quantity=100), task=f"mix-{n}-{attempt}")
            if r.reason_code != "STALE_EVIDENCE":
                break
        with lock:
            results.append(r)

    threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    # three buys and three sells of 100 against a limit of 200 on each side: two of each fit
    assert sum(r.final_verdict is Verdict.ALLOW for r in results) == 4
    assert totals(traw) == (0, 200, 200)
    assert_invariants(tdb)


def test_a_stale_position_read_is_retried_not_committed(tpipeline, traw, monkeypatch) -> None:
    """If the position changes between the decision and the write, the controller refuses
    (STALE_EVIDENCE) instead of writing a total computed from the old row."""
    from pipeline_support import at_stage

    def bump(conn=traw):
        conn.execute("UPDATE positions SET net_qty = 1, version = version + 1 WHERE id = ?",
                     (T.POSITION_INDEX,))

    seen = at_stage(monkeypatch, "before_begin", bump)
    r = go(tpipeline, order(quantity=10))
    assert seen
    assert r.final_verdict is not Verdict.ALLOW
    assert r.reason_code == "STALE_EVIDENCE"
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 0
    assert go(tpipeline, order(quantity=10)).final_verdict is Verdict.ALLOW


def test_mandates_expiring_between_orders_are_checked_each_time(tdb, traw) -> None:
    just_before = FixedClock(NOW + timedelta(days=30) - timedelta(seconds=1))
    just_after = FixedClock(NOW + timedelta(days=30))
    early = Pipeline(tdb, clock=just_before, busy_timeout_s=5.0, audit_backoff_s=0.01)
    late = Pipeline(tdb, clock=just_after, busy_timeout_s=5.0, audit_backoff_s=0.01)
    # the price expires after 12 hours, so move to a fresh one first
    traw.execute("INSERT INTO reference_prices (id, instrument_id, price_minor, as_of_at,"
                 " expires_at, source) VALUES ('PRC-9001', ?, 2450000, ?, ?, 'feed')",
                 (T.INDEX, to_ts(NOW + timedelta(days=30) - timedelta(minutes=5)),
                  to_ts(NOW + timedelta(days=31))))
    traw.execute("UPDATE instruments SET reference_price_id = 'PRC-9001', version = version + 1"
                 " WHERE id = ?", (T.INDEX,))
    assert go(early, order()).final_verdict is Verdict.ALLOW
    assert blocked_on(go(late, order()))[0] == "mandate_current"


@pytest.mark.parametrize("changed", [
    "quantity = 1", "limit_price_minor = 1", "side = 'sell'", "mandate_id = 'MND-3013'",
    "created_at = '2020-01-01T00:00:00Z'"])
def test_a_cancellation_cannot_also_change_the_order(changed, tpipeline, traw) -> None:
    placed_order = go(tpipeline, order(quantity=40))
    order_id = placed_order.agent_view().result["order_id"]
    traw.execute("PRAGMA foreign_keys = OFF")
    with pytest.raises(sqlite3.IntegrityError, match="open -> cancelled only"):
        traw.execute(
            f"UPDATE trade_orders SET status = 'cancelled', cancelled_by_decision_id = ?,"  # noqa: S608
            f" cancelled_at = ?, {changed}, version = version + 1 WHERE id = ?",
            (placed_order.decision_id, to_ts(NOW), order_id))
