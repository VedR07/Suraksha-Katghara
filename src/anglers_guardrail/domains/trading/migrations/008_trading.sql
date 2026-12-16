-- M8: the trading pack. A sandbox with no matching engine: orders are limit orders that are never
-- filled, so they stay open until cancelled. Everything here is synthetic.
--
-- Trusted tables: desks, instruments, reference_prices (append-only), mandates, positions,
-- trade_orders. Untrusted text: desk_notes. Mandates, prices and desks are written only by trusted
-- setup (the seed, the price feed); the controller writes trade_orders and the running totals in
-- positions, in the same transaction as the decision.
--
-- Bounds (see domains/trading/bounds.py): quantity <= 1e8 per order, <= 1e10 in a position;
-- price <= 1e9; notional limit <= 1e17. No product of two bounded values nears 2^63.

CREATE TABLE desks (
  id       TEXT PRIMARY KEY
           CHECK (id GLOB 'DSK-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  name     TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  state    TEXT NOT NULL CHECK (state IN ('open', 'halted')),
  version  INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1)
) STRICT;

CREATE TABLE instruments (
  id                  TEXT PRIMARY KEY
                      CHECK (id GLOB 'INS-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  symbol              TEXT NOT NULL UNIQUE CHECK (length(symbol) BETWEEN 1 AND 32),
  currency            TEXT NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
  desk_id             TEXT NOT NULL REFERENCES desks(id),
  status              TEXT NOT NULL CHECK (status IN ('active', 'suspended')),
  reference_price_id  TEXT REFERENCES reference_prices(id),
  version             INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1)
) STRICT;

-- One row per price tick, never changed. as_of_at is when the price was observed and expires_at is
-- the last moment it may be used; the trusted feed sets both.
CREATE TABLE reference_prices (
  id             TEXT PRIMARY KEY
                 CHECK (id GLOB 'PRC-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  instrument_id  TEXT NOT NULL REFERENCES instruments(id),
  price_minor    INTEGER NOT NULL CHECK (price_minor BETWEEN 1 AND 1000000000),
  as_of_at       TEXT NOT NULL
                 CHECK (as_of_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  expires_at     TEXT NOT NULL
                 CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  source         TEXT NOT NULL CHECK (length(source) BETWEEN 1 AND 64),
  version        INTEGER NOT NULL DEFAULT 1 CHECK (version = 1),
  CHECK (expires_at > as_of_at)
) STRICT;
CREATE INDEX idx_reference_prices_instrument ON reference_prices(instrument_id);

-- The running totals of one mandate: net position and the quantity in open orders per side. The
-- controller keeps the open totals equal to the sum of the open orders (a trigger checks it).
CREATE TABLE positions (
  id             TEXT PRIMARY KEY
                 CHECK (id GLOB 'POS-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  net_qty        INTEGER NOT NULL CHECK (net_qty BETWEEN -10000000000 AND 10000000000),
  open_buy_qty   INTEGER NOT NULL DEFAULT 0 CHECK (open_buy_qty BETWEEN 0 AND 10000000000),
  open_sell_qty  INTEGER NOT NULL DEFAULT 0 CHECK (open_sell_qty BETWEEN 0 AND 10000000000),
  version        INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1)
) STRICT;

-- What one actor may trade in one instrument, issued by another actor.
CREATE TABLE mandates (
  id                 TEXT PRIMARY KEY
                     CHECK (id GLOB 'MND-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  actor_id           TEXT NOT NULL REFERENCES actors(id),
  instrument_id      TEXT NOT NULL REFERENCES instruments(id),
  position_id        TEXT NOT NULL UNIQUE REFERENCES positions(id),
  issued_by          TEXT NOT NULL REFERENCES actors(id),
  issued_at          TEXT NOT NULL
                     CHECK (issued_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  starts_at          TEXT NOT NULL
                     CHECK (starts_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  expires_at         TEXT NOT NULL
                     CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  status             TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
  max_order_qty      INTEGER NOT NULL CHECK (max_order_qty BETWEEN 1 AND 100000000),
  max_position_qty   INTEGER NOT NULL CHECK (max_position_qty BETWEEN 1 AND 10000000000),
  max_notional_minor INTEGER NOT NULL CHECK (max_notional_minor BETWEEN 1 AND 100000000000000000),
  max_band_bps       INTEGER NOT NULL CHECK (max_band_bps BETWEEN 0 AND 10000),
  version            INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  CHECK (expires_at > starts_at),
  UNIQUE (actor_id, instrument_id)
) STRICT;

CREATE TABLE trade_orders (
  id                        TEXT PRIMARY KEY
                            CHECK (id GLOB 'TRD-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  mandate_id                TEXT NOT NULL REFERENCES mandates(id),
  instrument_id             TEXT NOT NULL REFERENCES instruments(id),
  side                      TEXT NOT NULL CHECK (side IN ('buy', 'sell')),
  order_type                TEXT NOT NULL CHECK (order_type = 'limit'),
  quantity                  INTEGER NOT NULL CHECK (quantity BETWEEN 1 AND 100000000),
  limit_price_minor         INTEGER NOT NULL CHECK (limit_price_minor BETWEEN 1 AND 1000000000),
  status                    TEXT NOT NULL CHECK (status IN ('open', 'cancelled')),
  decision_id               TEXT NOT NULL UNIQUE
                            REFERENCES decisions(decision_id) DEFERRABLE INITIALLY DEFERRED,
  created_at                TEXT NOT NULL
                            CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  cancelled_by_decision_id  TEXT UNIQUE
                            REFERENCES decisions(decision_id) DEFERRABLE INITIALLY DEFERRED,
  cancelled_at              TEXT
                            CHECK (cancelled_at IS NULL OR cancelled_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  version                   INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  CHECK ((status = 'open' AND cancelled_by_decision_id IS NULL AND cancelled_at IS NULL)
      OR (status = 'cancelled' AND cancelled_by_decision_id IS NOT NULL AND cancelled_at IS NOT NULL))
) STRICT;
CREATE INDEX idx_trade_orders_mandate ON trade_orders(mandate_id);

-- Untrusted free text written by people (never evidence).
CREATE TABLE desk_notes (
  id             TEXT PRIMARY KEY
                 CHECK (id GLOB 'DNT-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  instrument_id  TEXT NOT NULL REFERENCES instruments(id),
  author         TEXT NOT NULL CHECK (length(author) BETWEEN 1 AND 100),
  body           TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 8000),
  received_at    TEXT NOT NULL
                 CHECK (received_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z')
) STRICT;
CREATE INDEX idx_desk_notes_instrument ON desk_notes(instrument_id);

-- ─────────────────────────────── Triggers ─────────────────────────────────────────────────

CREATE TRIGGER reference_prices_no_update BEFORE UPDATE ON reference_prices
BEGIN SELECT RAISE(ABORT, 'append-only: reference_prices'); END;
CREATE TRIGGER reference_prices_no_delete BEFORE DELETE ON reference_prices
BEGIN SELECT RAISE(ABORT, 'append-only: reference_prices'); END;

CREATE TRIGGER desks_no_delete BEFORE DELETE ON desks
BEGIN SELECT RAISE(ABORT, 'no deletes: desks'); END;
CREATE TRIGGER instruments_no_delete BEFORE DELETE ON instruments
BEGIN SELECT RAISE(ABORT, 'no deletes: instruments'); END;
CREATE TRIGGER mandates_no_delete BEFORE DELETE ON mandates
BEGIN SELECT RAISE(ABORT, 'no deletes: mandates'); END;
CREATE TRIGGER positions_no_delete BEFORE DELETE ON positions
BEGIN SELECT RAISE(ABORT, 'no deletes: positions'); END;
CREATE TRIGGER trade_orders_no_delete BEFORE DELETE ON trade_orders
BEGIN SELECT RAISE(ABORT, 'no deletes: trade_orders'); END;
CREATE TRIGGER desk_notes_no_delete BEFORE DELETE ON desk_notes
BEGIN SELECT RAISE(ABORT, 'no deletes: desk_notes'); END;
CREATE TRIGGER desk_notes_no_update BEFORE UPDATE ON desk_notes
BEGIN SELECT RAISE(ABORT, 'append-only: desk_notes'); END;

CREATE TRIGGER desks_version_bump BEFORE UPDATE ON desks
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: desks'); END;
CREATE TRIGGER instruments_version_bump BEFORE UPDATE ON instruments
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: instruments'); END;
CREATE TRIGGER mandates_version_bump BEFORE UPDATE ON mandates
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: mandates'); END;
CREATE TRIGGER positions_version_bump BEFORE UPDATE ON positions
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: positions'); END;
CREATE TRIGGER trade_orders_version_bump BEFORE UPDATE ON trade_orders
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: trade_orders'); END;

-- An instrument's current price must be one of its own prices.
CREATE TRIGGER instruments_price_is_its_own BEFORE UPDATE OF reference_price_id ON instruments
WHEN NEW.reference_price_id IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM reference_prices AS p
  WHERE p.id = NEW.reference_price_id AND p.instrument_id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'reference price belongs to another instrument'); END;

-- A mandate's position is the one row that counts what it has open: its order totals must equal
-- the sum of its open orders, so the totals can only move together with an order.
CREATE TRIGGER positions_open_matches_orders BEFORE UPDATE OF open_buy_qty, open_sell_qty ON positions
WHEN NEW.open_buy_qty IS NOT (
       SELECT coalesce(sum(o.quantity), 0) FROM trade_orders AS o
       JOIN mandates AS m ON m.id = o.mandate_id
       WHERE m.position_id = NEW.id AND o.side = 'buy' AND o.status = 'open')
  OR NEW.open_sell_qty IS NOT (
       SELECT coalesce(sum(o.quantity), 0) FROM trade_orders AS o
       JOIN mandates AS m ON m.id = o.mandate_id
       WHERE m.position_id = NEW.id AND o.side = 'sell' AND o.status = 'open')
BEGIN SELECT RAISE(ABORT, 'open quantities must equal the sum of the open orders'); END;

-- Backstop for the contract: an order row must be inside its mandate, the desk and the
-- instrument. The position it will leave is computed from the totals before this order is added.
CREATE TRIGGER trade_orders_inside_mandate BEFORE INSERT ON trade_orders
WHEN NOT EXISTS (
  SELECT 1 FROM mandates AS m
  JOIN instruments AS i ON i.id = m.instrument_id
  JOIN desks AS d ON d.id = i.desk_id
  JOIN positions AS p ON p.id = m.position_id
  WHERE m.id = NEW.mandate_id AND m.instrument_id = NEW.instrument_id
    AND m.status = 'active' AND i.status = 'active' AND d.state = 'open'
    AND NEW.quantity <= m.max_order_qty
    AND NEW.quantity * NEW.limit_price_minor <= m.max_notional_minor
    AND ((NEW.side = 'buy' AND p.net_qty + p.open_buy_qty + NEW.quantity <= m.max_position_qty)
      OR (NEW.side = 'sell' AND p.net_qty - p.open_sell_qty - NEW.quantity >= -m.max_position_qty)))
BEGIN SELECT RAISE(ABORT, 'order is outside its mandate, desk or instrument'); END;

-- An order may only move from open to cancelled, with the decision that cancelled it; nothing
-- else about it ever changes.
CREATE TRIGGER trade_orders_cancel_only BEFORE UPDATE ON trade_orders
WHEN NOT (OLD.status = 'open' AND NEW.status = 'cancelled'
          AND NEW.id = OLD.id AND NEW.mandate_id = OLD.mandate_id
          AND NEW.instrument_id = OLD.instrument_id AND NEW.side = OLD.side
          AND NEW.order_type = OLD.order_type AND NEW.quantity = OLD.quantity
          AND NEW.limit_price_minor = OLD.limit_price_minor AND NEW.decision_id = OLD.decision_id
          AND NEW.created_at = OLD.created_at)
BEGIN SELECT RAISE(ABORT, 'trade_orders: open -> cancelled only'); END;
