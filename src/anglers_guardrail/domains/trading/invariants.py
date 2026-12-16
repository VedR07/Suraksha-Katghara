"""Trading ledger invariants (checked by `angler integrity` and after every integration test):

  - every position's open totals equal the sum of the open orders of its mandate;
  - every order, and every cancellation, was made by an ALLOW decision;
  - no order is outside its mandate's per-order and notional limits, and no position is outside
    its mandate's position limit (counting open orders on the same side).
"""

from __future__ import annotations

from anglers_guardrail.domain_api import InvariantSpec

INVARIANT_SQL: dict[str, str] = {
    "POSITION_OPEN_TOTALS_MISMATCH": """
        SELECT p.id FROM positions AS p JOIN mandates AS m ON m.position_id = p.id
        WHERE p.open_buy_qty IS NOT (SELECT coalesce(sum(o.quantity), 0) FROM trade_orders AS o
                                     WHERE o.mandate_id = m.id AND o.side = 'buy'
                                       AND o.status = 'open')
           OR p.open_sell_qty IS NOT (SELECT coalesce(sum(o.quantity), 0) FROM trade_orders AS o
                                      WHERE o.mandate_id = m.id AND o.side = 'sell'
                                        AND o.status = 'open')""",
    "ORDER_WITHOUT_ALLOW": """
        SELECT o.id FROM trade_orders AS o
        LEFT JOIN decisions AS d ON d.decision_id = o.decision_id
        WHERE d.final_verdict IS NOT 'ALLOW'""",
    "CANCEL_WITHOUT_ALLOW": """
        SELECT o.id FROM trade_orders AS o
        LEFT JOIN decisions AS d ON d.decision_id = o.cancelled_by_decision_id
        WHERE o.status = 'cancelled' AND d.final_verdict IS NOT 'ALLOW'""",
    "ORDER_OUTSIDE_MANDATE": """
        SELECT o.id FROM trade_orders AS o JOIN mandates AS m ON m.id = o.mandate_id
        WHERE o.quantity > m.max_order_qty
           OR o.quantity * o.limit_price_minor > m.max_notional_minor
           OR o.instrument_id <> m.instrument_id""",
    "POSITION_OUTSIDE_LIMIT": """
        SELECT p.id FROM positions AS p JOIN mandates AS m ON m.position_id = p.id
        WHERE p.net_qty + p.open_buy_qty > m.max_position_qty
           OR p.net_qty - p.open_sell_qty < -m.max_position_qty""",
}

INVARIANTS: tuple[InvariantSpec, ...] = tuple(
    InvariantSpec(name, sql=sql) for name, sql in INVARIANT_SQL.items())
