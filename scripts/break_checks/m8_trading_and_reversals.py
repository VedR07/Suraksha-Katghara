"""M8 break checks: the trading pack (arithmetic predicates, overflow bounds, limits, triggers,
access) and the two reversal operations of the e-commerce pack. Run from anywhere:
uv run scripts/break_checks/m8_trading_and_reversals.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

SRC = "src/anglers_guardrail/domains"
T = f"{SRC}/trading"
E = f"{SRC}/ecommerce"
T_PRED = f"{T}/predicates.py"
T_OPS = f"{T}/ops.py"
T_BOUNDS = f"{T}/bounds.py"
T_SQL = f"{T}/migrations/008_trading.sql"
T_SUBMIT = f"{T}/contracts/submit_order.yaml"
T_EXEC = f"{T}/executors.py"
T_INV = f"{T}/invariants.py"
T_ACCESS = f"{T}/access_policy.yaml"
T_RISK = f"{T}/risk_policy.yaml"
R = f"{SRC}/reversals"
E_REVERSE = f"{R}/contracts/reverse_refund.yaml"
E_REVERT = f"{R}/contracts/revert_customer_address.yaml"
E_EXEC = f"{R}/executors.py"
E_SQL = f"{E}/migrations/007_reversals.sql"

TRADING = ("tests/trading",)
PREDICATES = ("tests/trading/test_trading_predicates.py",)
ORDERS = ("tests/trading/test_trading_orders.py",)
GOVERNANCE = ("tests/trading/test_trading_governance.py",)
REVERSALS = ("tests/pipeline/test_reversals.py",)

BREAKS = [
    # ── the arithmetic ──
    Break("(1) the position limit ignores open buy orders", T_PRED,
          'result = v["net"] + v["open_buy"] + v["quantity"]',
          'result = v["net"] + v["quantity"]', tests=PREDICATES),
    Break("(2) the position limit ignores open sell orders", T_PRED,
          'result = v["net"] - v["open_sell"] - v["quantity"]',
          'result = v["net"] - v["quantity"]', tests=PREDICATES),
    Break("(3) the position limit may be reached but not equalled (off by one)", T_PRED,
          'if result > v["limit"]:', 'if result >= v["limit"]:', tests=PREDICATES),
    Break("(4) the price band edge is excluded (off by one)", T_PRED,
          'if away > v["reference"] * v["band_bps"]:',
          'if away >= v["reference"] * v["band_bps"]:', tests=PREDICATES),
    Break("(5) the notional limit edge is excluded (off by one)", T_PRED,
          'if notional > v["limit"]:', 'if notional >= v["limit"]:', tests=PREDICATES),
    Break("(6) the notional check no longer refuses out-of-bounds operands (overflow guard)",
          T_PRED,
          '        _within("limit", v["limit"], 1, MAX_NOTIONAL_MINOR)\n'
          '        _within("quantity", v["quantity"], -MAX_ORDER_QTY, MAX_ORDER_QTY)\n'
          '        _within("price", v["price"], -MAX_PRICE_MINOR, MAX_PRICE_MINOR)\n',
          '        _within("limit", v["limit"], 1, MAX_NOTIONAL_MINOR)\n', tests=PREDICATES),
    Break("(7) an unknown side is treated as a sell", T_PRED,
          "        if not _is_str(s) or s not in SIDES:\n", "        if not _is_str(s):\n",
          tests=PREDICATES),
    # ── the bounds (nothing may approach 2**63) ──
    Break("(8) the proposal model no longer bounds the quantity", T_OPS,
          "Quantity = Annotated[int, Field(strict=True, ge=1, le=MAX_ORDER_QTY)]",
          "Quantity = Annotated[int, Field(strict=True, ge=1)]", tests=ORDERS),
    Break("(9) the schema no longer bounds an order's quantity", T_SQL,
          "CHECK (quantity BETWEEN 1 AND 100000000),", "CHECK (quantity >= 1),",
          tests=ORDERS),
    Break("(10) the schema no longer bounds a mandate's notional limit", T_SQL,
          "CHECK (max_notional_minor BETWEEN 1 AND 100000000000000000),",
          "CHECK (max_notional_minor >= 1),", tests=ORDERS),
    Break("(11) the notional bound is raised past the signed 64-bit limit", T_BOUNDS,
          "MAX_NOTIONAL_MINOR = 10**17", "MAX_NOTIONAL_MINOR = 10**19", tests=PREDICATES),
    # ── the contract ──
    Break("(12) a halted desk is not checked", T_SUBMIT,
          "args: {actual: desk.state, expected: {const: open}}",
          "args: {actual: instrument.status, expected: {const: active}}", tests=ORDERS),
    Break("(13) the mandate need not belong to the actor", T_SUBMIT,
          "args: {child: mandate.actor_id, parent: actor.id}",
          "args: {child: mandate.actor_id, parent: mandate.actor_id}", tests=ORDERS),
    Break("(14) a trader may issue their own mandate", T_SUBMIT,
          "args: {a: mandate.issued_by, b: actor.id}",
          "args: {a: mandate.issued_by, b: mandate.instrument_id}", tests=ORDERS),
    Break("(15) the reference price's freshness is judged by the mandate's expiry", T_SUBMIT,
          "args: {expires_at: ref_price.expires_at, not_before: ref_price.as_of_at}",
          "args: {expires_at: mandate.expires_at, not_before: ref_price.as_of_at}",
          tests=ORDERS),
    Break("(16) the position limit reads the open sells as the open buys", T_SUBMIT,
          "open_buy: position.open_buy_qty,", "open_buy: position.open_sell_qty,",
          tests=ORDERS),
    # ── the executors ──
    Break("(17) a placed order does not raise the position's open total", T_EXEC,
          '        (position[column] + quantity, position["id"], position["version"]))',
          '        (position[column], position["id"], position["version"]))', tests=ORDERS),
    Break("(18) a cancelled order does not free its room", T_EXEC,
          '        (position[column] - order["quantity"], position["id"], position["version"]))',
          '        (position[column], position["id"], position["version"]))', tests=ORDERS),
    # ── the database as a second wall ──
    Break("(19) the open totals may change without an order", T_SQL,
          "WHEN NEW.open_buy_qty IS NOT (", "WHEN 0 AND NEW.open_buy_qty IS NOT (",
          tests=ORDERS),
    Break("(20) the database no longer checks the position limit on insert", T_SQL,
          "    AND ((NEW.side = 'buy' AND p.net_qty + p.open_buy_qty + NEW.quantity <= "
          "m.max_position_qty)\n",
          "    AND ((NEW.side = 'buy' AND 1)\n", tests=ORDERS),
    Break("(21) an order's quantity may change after it is placed", T_SQL,
          "AND NEW.order_type = OLD.order_type AND NEW.quantity = OLD.quantity\n",
          "AND NEW.order_type = OLD.order_type\n", tests=ORDERS),
    # ── the ledger invariants ──
    Break("(22) the invariant for a position over its limit ignores the buy side", T_INV,
          "WHERE p.net_qty + p.open_buy_qty > m.max_position_qty\n           OR p.net_qty",
          "WHERE 0\n           OR p.net_qty", tests=GOVERNANCE),
    Break("(23) the invariant for open totals is not checked", T_INV,
          "WHERE p.open_buy_qty IS NOT (SELECT", "WHERE 0 AND p.open_buy_qty IS NOT (SELECT",
          tests=GOVERNANCE),
    # ── access and trust ──
    Break("(24) the controller may change a mandate", T_ACCESS,
          "      positions: [open_buy_qty, open_sell_qty, version]",
          "      positions: [open_buy_qty, open_sell_qty, version]\n"
          "      mandates: [max_order_qty, version]", tests=GOVERNANCE + ("tests/db",)),
    Break("(25) desk notes are evidence", T_ACCESS,
          "evidence: [desks, instruments, reference_prices, mandates, positions, trade_orders]\n"
          "  # Untrusted free text: never evidence.\n  untrusted: [desk_notes]",
          "evidence: [desks, instruments, reference_prices, mandates, positions, trade_orders,"
          " desk_notes]\n  # Untrusted free text: never evidence.\n  untrusted: []",
          tests=GOVERNANCE),
    Break("(26) an order is Tier 2 (as on a real exchange) without the policy saying so", T_RISK,
          "    reversibility: 1  # sandbox: no matching engine, the order is never filled and"
          " can be cancelled\n",
          "    reversibility: 2  # sandbox: no matching engine, the order is never filled and"
          " can be cancelled\n", tests=GOVERNANCE),
    # ── reverse_refund and revert_customer_address ──
    Break("(27) a refund's reversal approval may be issued by the actor themself", E_REVERSE,
          "args: {a: approval.approved_by, b: actor.id}",
          "args: {a: approval.approved_by, b: approval.refund_id}", tests=REVERSALS),
    Break("(28) an address revert approval may be issued by the actor themself", E_REVERT,
          "args: {a: approval.approved_by, b: actor.id}",
          "args: {a: approval.approved_by, b: approval.history_id}", tests=REVERSALS),
    Break("(29) a reversal approval is not checked for use", E_REVERSE,
          "    predicate: unused\n    args: {record: approval}",
          "    predicate: exists\n    args: {record: approval}", tests=REVERSALS),
    Break("(30) any history row may be reverted, not only the latest", E_REVERT,
          "args: {actual: history.id, expected: customer.last_history_id}",
          "args: {actual: history.id, expected: history.id}", tests=REVERSALS),
    Break("(31) the revert window is the approval's expiry, not the change's", E_REVERT,
          "args: {expires_at: history.revert_expires_at, not_before: history.recorded_at}",
          "args: {expires_at: approval.expires_at, not_before: history.recorded_at}",
          tests=REVERSALS),
    Break("(32) a reversal does not give the money back to the order", E_EXEC,
          '        (order["refunded_minor"] - amount, order["id"], order["version"]))',
          '        (order["refunded_minor"], order["id"], order["version"]))', tests=REVERSALS),
    Break("(33) a refund's state may move without a reversal row", E_SQL,
          "WHEN NOT (OLD.state = 'applied' AND NEW.state = 'reversed' AND NEW.id = OLD.id",
          "WHEN 0 AND NOT (OLD.state = 'applied' AND NEW.state = 'reversed' AND NEW.id = OLD.id",
          tests=REVERSALS),
    Break("(34) the customer's history pointer may name any row", E_SQL,
          "WHEN NEW.last_history_id IS NOT (\n",
          "WHEN 0 AND NEW.last_history_id IS NOT (\n", tests=REVERSALS),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
