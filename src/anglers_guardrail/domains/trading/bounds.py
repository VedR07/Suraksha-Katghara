"""The numeric bounds of the trading pack, in one place.

Every number that is multiplied or added in a predicate or a trigger is bounded here, in the
proposal models (ops.py) and in the CHECK constraints (migrations/008_trading.sql), so no product
can approach SQLite's 64-bit limit (9.22e18):

    quantity x price         <= 1e8 x 1e9  = 1e17    (about 1% of the limit)
    |price - reference| x 1e4 <= 1e9 x 1e4  = 1e13
    reference x band_bps      <= 1e9 x 1e4  = 1e13
    net + open buys + order   <= 3 x 1e10   = 3e10

The predicates also refuse (UNDECIDABLE) any operand outside these bounds, so a row that somehow
held a larger value fails closed instead of being computed with.
"""

MAX_ORDER_QTY = 10**8  # units in one order and in a mandate's per-order limit
MAX_POSITION_QTY = 10**10  # |net position|, open buys, open sells and the position limit
MAX_PRICE_MINOR = 10**9  # a limit price or a reference price, in minor units of the currency
MAX_NOTIONAL_MINOR = 10**17  # a mandate's notional limit
MAX_BAND_BPS = 10_000  # a price band is at most 100%
