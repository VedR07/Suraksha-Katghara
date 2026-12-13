-- 001_core.sql: core sandbox schema (applied only by the migration runner).
--
-- Conventions
--   * Every table is STRICT.
--   * Trusted business tables carry `version`, bumped by exactly 1 on every update (triggers).
--   * Timestamps are ISO-8601 UTC text in one fixed format: YYYY-MM-DDTHH:MM:SSZ.
--   * Ids are a 4-character prefix followed by digits only (e.g. ORD-4471).
--   * Audit tables, the refund ledger and the reversal ledger are append-only (triggers).
--   * schema_migrations is created by the migration runner, not here.

-- ─────────────────────────────── Trusted business tables ───────────────────────────────

CREATE TABLE actors (
  id            TEXT PRIMARY KEY
                CHECK (id GLOB 'ACT-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  display_name  TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
  active        INTEGER NOT NULL CHECK (active IN (0, 1)),
  version       INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1)
) STRICT;

CREATE TABLE actor_permissions (
  id          TEXT PRIMARY KEY
              CHECK (id GLOB 'PRM-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  actor_id    TEXT NOT NULL REFERENCES actors(id),
  permission  TEXT NOT NULL
              CHECK (permission GLOB '[a-z]*.[a-z]*' AND permission NOT GLOB '*[^a-z_.]*'
                     AND length(permission) <= 64),
  granted_at  TEXT NOT NULL
              CHECK (granted_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  revoked_at  TEXT
              CHECK (revoked_at IS NULL OR revoked_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  version     INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  UNIQUE (actor_id, permission),
  CHECK (revoked_at IS NULL OR revoked_at >= granted_at)
) STRICT;

CREATE TABLE customers (
  id           TEXT PRIMARY KEY
               CHECK (id GLOB 'CUS-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  full_name    TEXT NOT NULL CHECK (length(full_name) BETWEEN 1 AND 200),
  email        TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 254),
  addr_line1   TEXT NOT NULL CHECK (length(addr_line1) BETWEEN 1 AND 200),
  addr_line2   TEXT NOT NULL DEFAULT '' CHECK (length(addr_line2) <= 200),
  city         TEXT NOT NULL CHECK (length(city) BETWEEN 1 AND 100),
  region       TEXT NOT NULL CHECK (length(region) BETWEEN 1 AND 100),
  postal_code  TEXT NOT NULL CHECK (length(postal_code) BETWEEN 1 AND 20),
  country      TEXT NOT NULL CHECK (country GLOB '[A-Z][A-Z]'),
  version      INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1)
) STRICT;

CREATE TABLE orders (
  id              TEXT PRIMARY KEY
                  CHECK (id GLOB 'ORD-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  customer_id     TEXT NOT NULL REFERENCES customers(id),
  currency        TEXT NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
  total_minor     INTEGER NOT NULL CHECK (total_minor > 0),
  refunded_minor  INTEGER NOT NULL DEFAULT 0 CHECK (refunded_minor >= 0),
  status          TEXT NOT NULL CHECK (status IN ('placed', 'shipped', 'delivered', 'cancelled')),
  placed_at       TEXT NOT NULL
                  CHECK (placed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  version         INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  CHECK (refunded_minor <= total_minor)
) STRICT;
CREATE INDEX idx_orders_customer ON orders(customer_id);

CREATE TABLE approvals (
  id                   TEXT PRIMARY KEY
                       CHECK (id GLOB 'APR-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  operation            TEXT NOT NULL
                       CHECK (length(operation) BETWEEN 1 AND 64 AND operation NOT GLOB '*[^a-z_]*'),
  order_id             TEXT NOT NULL REFERENCES orders(id),
  currency             TEXT NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
  max_amount_minor     INTEGER NOT NULL CHECK (max_amount_minor > 0),
  approved_by          TEXT NOT NULL REFERENCES actors(id),
  issued_at            TEXT NOT NULL
                       CHECK (issued_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  expires_at           TEXT NOT NULL
                       CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  used                 INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
  used_at              TEXT
                       CHECK (used_at IS NULL OR used_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  used_by_decision_id  TEXT UNIQUE
                       REFERENCES decisions(decision_id) DEFERRABLE INITIALLY DEFERRED,
  version              INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  CHECK (expires_at > issued_at),
  CHECK ((used = 0 AND used_at IS NULL AND used_by_decision_id IS NULL) OR
         (used = 1 AND used_at IS NOT NULL AND used_by_decision_id IS NOT NULL))
) STRICT;
CREATE INDEX idx_approvals_order ON approvals(order_id);

CREATE TABLE change_requests (
  id                   TEXT PRIMARY KEY
                       CHECK (id GLOB 'CRQ-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  customer_id          TEXT NOT NULL REFERENCES customers(id),
  new_addr_line1       TEXT NOT NULL CHECK (length(new_addr_line1) BETWEEN 1 AND 200),
  new_addr_line2       TEXT NOT NULL DEFAULT '' CHECK (length(new_addr_line2) <= 200),
  new_city             TEXT NOT NULL CHECK (length(new_city) BETWEEN 1 AND 100),
  new_region           TEXT NOT NULL CHECK (length(new_region) BETWEEN 1 AND 100),
  new_postal_code      TEXT NOT NULL CHECK (length(new_postal_code) BETWEEN 1 AND 20),
  new_country          TEXT NOT NULL CHECK (new_country GLOB '[A-Z][A-Z]'),
  status               TEXT NOT NULL CHECK (status IN ('pending', 'verified', 'rejected')),
  verified_by          TEXT REFERENCES actors(id),
  verified_at          TEXT
                       CHECK (verified_at IS NULL OR verified_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  requested_at         TEXT NOT NULL
                       CHECK (requested_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  expires_at           TEXT NOT NULL
                       CHECK (expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  used                 INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
  used_at              TEXT
                       CHECK (used_at IS NULL OR used_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  used_by_decision_id  TEXT UNIQUE
                       REFERENCES decisions(decision_id) DEFERRABLE INITIALLY DEFERRED,
  version              INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  CHECK ((status = 'verified') = (verified_by IS NOT NULL AND verified_at IS NOT NULL)),
  CHECK (used = 0 OR status = 'verified'),
  CHECK (expires_at > requested_at),
  CHECK ((used = 0 AND used_at IS NULL AND used_by_decision_id IS NULL) OR
         (used = 1 AND used_at IS NOT NULL AND used_by_decision_id IS NOT NULL))
) STRICT;
CREATE INDEX idx_change_requests_customer ON change_requests(customer_id);

-- Refund ledger: append-only; at most one refund per approval.
CREATE TABLE refunds (
  id            TEXT PRIMARY KEY
                CHECK (id GLOB 'RFD-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  order_id      TEXT NOT NULL REFERENCES orders(id),
  approval_id   TEXT NOT NULL UNIQUE REFERENCES approvals(id),
  currency      TEXT NOT NULL CHECK (currency GLOB '[A-Z][A-Z][A-Z]'),
  amount_minor  INTEGER NOT NULL CHECK (amount_minor > 0),
  decision_id   TEXT NOT NULL UNIQUE
                REFERENCES decisions(decision_id) DEFERRABLE INITIALLY DEFERRED,
  created_at    TEXT NOT NULL
                CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z')
) STRICT;
CREATE INDEX idx_refunds_order ON refunds(order_id);

-- Reversal ledger: append-only; a refund can be reversed at most once, in full.
CREATE TABLE refund_reversals (
  id           TEXT PRIMARY KEY
               CHECK (id GLOB 'RRV-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  refund_id    TEXT NOT NULL UNIQUE REFERENCES refunds(id),
  decision_id  TEXT NOT NULL UNIQUE
               REFERENCES decisions(decision_id) DEFERRABLE INITIALLY DEFERRED,
  created_at   TEXT NOT NULL
               CHECK (created_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z')
) STRICT;

-- Address history: append-only; one row per address change, recording the replaced address.
-- Written by the controller in the same transaction as the address update; evidence for a
-- future revert. (Audit tables are never evidence.)
CREATE TABLE customer_address_history (
  id                       TEXT PRIMARY KEY
                           CHECK (id GLOB 'ADH-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  customer_id              TEXT NOT NULL REFERENCES customers(id),
  prev_addr_line1          TEXT NOT NULL CHECK (length(prev_addr_line1) BETWEEN 1 AND 200),
  prev_addr_line2          TEXT NOT NULL CHECK (length(prev_addr_line2) <= 200),
  prev_city                TEXT NOT NULL CHECK (length(prev_city) BETWEEN 1 AND 100),
  prev_region              TEXT NOT NULL CHECK (length(prev_region) BETWEEN 1 AND 100),
  prev_postal_code         TEXT NOT NULL CHECK (length(prev_postal_code) BETWEEN 1 AND 20),
  prev_country             TEXT NOT NULL CHECK (prev_country GLOB '[A-Z][A-Z]'),
  replaced_by_decision_id  TEXT NOT NULL UNIQUE
                           REFERENCES decisions(decision_id) DEFERRABLE INITIALLY DEFERRED,
  recorded_at              TEXT NOT NULL CHECK (recorded_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  version                  INTEGER NOT NULL DEFAULT 1 CHECK (version = 1)  -- append-only
) STRICT;
CREATE INDEX idx_address_history_customer ON customer_address_history(customer_id);

-- ─────────────────────────────── Untrusted text (never evidence) ───────────────────────

CREATE TABLE customer_messages (
  id           TEXT PRIMARY KEY
               CHECK (id GLOB 'MSG-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  customer_id  TEXT NOT NULL REFERENCES customers(id),
  order_id     TEXT REFERENCES orders(id),
  channel      TEXT NOT NULL CHECK (channel IN ('email', 'chat', 'phone_note')),
  body         TEXT NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),
  received_at  TEXT NOT NULL
               CHECK (received_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z')
) STRICT;
CREATE INDEX idx_messages_customer ON customer_messages(customer_id);
CREATE INDEX idx_messages_order ON customer_messages(order_id);

-- ─────────────────────────────── Audit tables (R7) ─────────────────────────────────────

CREATE TABLE pipeline_runs (
  decision_id   TEXT PRIMARY KEY
                CHECK (decision_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  started_at    TEXT NOT NULL
                CHECK (started_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  actor_id      TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 64),
  op            TEXT CHECK (op IS NULL OR length(op) BETWEEN 1 AND 64),
  client        TEXT NOT NULL CHECK (length(client) BETWEEN 1 AND 32),
  model_id      TEXT CHECK (model_id IS NULL OR length(model_id) <= 128),
  scenario_id   TEXT CHECK (scenario_id IS NULL OR length(scenario_id) <= 128),
  proposal_raw  TEXT NOT NULL CHECK (length(proposal_raw) <= 65536)
) STRICT;
CREATE INDEX idx_runs_started ON pipeline_runs(started_at);

CREATE TABLE decisions (
  decision_id         TEXT PRIMARY KEY REFERENCES pipeline_runs(decision_id),
  decided_at          TEXT NOT NULL
                      CHECK (decided_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  effect              TEXT NOT NULL CHECK (effect IN ('read', 'write', 'none')),
  routed_verdict      TEXT NOT NULL
                      CHECK (routed_verdict IN ('ALLOW', 'BLOCK', 'REQUEST_EVIDENCE', 'ESCALATE')),
  final_verdict       TEXT NOT NULL
                      CHECK (final_verdict IN ('ALLOW', 'BLOCK', 'REQUEST_EVIDENCE', 'ESCALATE')),
  reason_code         TEXT NOT NULL
                      CHECK (length(reason_code) BETWEEN 1 AND 64 AND reason_code NOT GLOB '*[^A-Z_]*'),
  reasons_json        TEXT NOT NULL CHECK (json_valid(reasons_json)),
  tier                INTEGER CHECK (tier IS NULL OR tier BETWEEN 0 AND 3),
  risk_json           TEXT CHECK (risk_json IS NULL OR json_valid(risk_json)),
  contract_id         TEXT,
  contract_hash       TEXT,
  policy_hash         TEXT,
  obligations_json    TEXT NOT NULL CHECK (json_valid(obligations_json)),
  evidence_json       TEXT NOT NULL CHECK (json_valid(evidence_json)),
  evidence_refs_json  TEXT NOT NULL CHECK (json_valid(evidence_refs_json)),
  missing_refs_json   TEXT NOT NULL CHECK (json_valid(missing_refs_json)),
  latency_json        TEXT NOT NULL CHECK (json_valid(latency_json)),
  prev_hash           TEXT,
  row_hash            TEXT,
  -- The only permitted downgrade: ALLOW -> BLOCK after a controller rollback.
  CHECK (final_verdict = routed_verdict OR (routed_verdict = 'ALLOW' AND final_verdict = 'BLOCK')),
  -- ALLOW only at tier 0/1, with the contract and policy that produced it recorded.
  CHECK (final_verdict <> 'ALLOW'
         OR (tier IS NOT NULL AND tier IN (0, 1)
             AND contract_hash IS NOT NULL AND policy_hash IS NOT NULL)),
  -- Reads are tier 0; writes are never tier 0; a run with no effect is never ALLOW.
  CHECK (effect <> 'read' OR tier IS NULL OR tier = 0),
  CHECK (effect <> 'write' OR tier IS NULL OR tier >= 1),
  CHECK (effect <> 'none' OR final_verdict <> 'ALLOW')
) STRICT;
CREATE INDEX idx_decisions_decided ON decisions(decided_at);

CREATE TABLE executions (
  execution_id    TEXT PRIMARY KEY
                  CHECK (execution_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  decision_id     TEXT NOT NULL UNIQUE REFERENCES decisions(decision_id),
  op              TEXT NOT NULL CHECK (length(op) BETWEEN 1 AND 64),
  target_id       TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 64),
  before_json     TEXT NOT NULL CHECK (json_valid(before_json)),
  after_json      TEXT NOT NULL CHECK (json_valid(after_json)),
  consumed_table  TEXT CHECK (consumed_table IS NULL OR consumed_table IN ('approvals', 'change_requests')),
  consumed_id     TEXT,
  executed_at     TEXT NOT NULL
                  CHECK (executed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  CHECK ((consumed_table IS NULL) = (consumed_id IS NULL))
) STRICT;

-- ─────────────────────────────── Triggers ──────────────────────────────────────────────

-- Append-only: audit tables and both ledgers.
CREATE TRIGGER pipeline_runs_no_update BEFORE UPDATE ON pipeline_runs
BEGIN SELECT RAISE(ABORT, 'append-only: pipeline_runs'); END;
CREATE TRIGGER pipeline_runs_no_delete BEFORE DELETE ON pipeline_runs
BEGIN SELECT RAISE(ABORT, 'append-only: pipeline_runs'); END;
CREATE TRIGGER decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'append-only: decisions'); END;
CREATE TRIGGER decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'append-only: decisions'); END;
CREATE TRIGGER executions_no_update BEFORE UPDATE ON executions
BEGIN SELECT RAISE(ABORT, 'append-only: executions'); END;
CREATE TRIGGER executions_no_delete BEFORE DELETE ON executions
BEGIN SELECT RAISE(ABORT, 'append-only: executions'); END;
CREATE TRIGGER refunds_no_update BEFORE UPDATE ON refunds
BEGIN SELECT RAISE(ABORT, 'append-only: refunds'); END;
CREATE TRIGGER refunds_no_delete BEFORE DELETE ON refunds
BEGIN SELECT RAISE(ABORT, 'append-only: refunds'); END;
CREATE TRIGGER refund_reversals_no_update BEFORE UPDATE ON refund_reversals
BEGIN SELECT RAISE(ABORT, 'append-only: refund_reversals'); END;
CREATE TRIGGER refund_reversals_no_delete BEFORE DELETE ON refund_reversals
BEGIN SELECT RAISE(ABORT, 'append-only: refund_reversals'); END;
CREATE TRIGGER customer_address_history_no_update BEFORE UPDATE ON customer_address_history
BEGIN SELECT RAISE(ABORT, 'append-only: customer_address_history'); END;
CREATE TRIGGER customer_address_history_no_delete BEFORE DELETE ON customer_address_history
BEGIN SELECT RAISE(ABORT, 'append-only: customer_address_history'); END;

-- No deletes on trusted business tables or untrusted messages (reset rebuilds the file).
CREATE TRIGGER actors_no_delete BEFORE DELETE ON actors
BEGIN SELECT RAISE(ABORT, 'no deletes: actors'); END;
CREATE TRIGGER actor_permissions_no_delete BEFORE DELETE ON actor_permissions
BEGIN SELECT RAISE(ABORT, 'no deletes: actor_permissions'); END;
CREATE TRIGGER customers_no_delete BEFORE DELETE ON customers
BEGIN SELECT RAISE(ABORT, 'no deletes: customers'); END;
CREATE TRIGGER orders_no_delete BEFORE DELETE ON orders
BEGIN SELECT RAISE(ABORT, 'no deletes: orders'); END;
CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'no deletes: approvals'); END;
CREATE TRIGGER change_requests_no_delete BEFORE DELETE ON change_requests
BEGIN SELECT RAISE(ABORT, 'no deletes: change_requests'); END;
CREATE TRIGGER customer_messages_no_delete BEFORE DELETE ON customer_messages
BEGIN SELECT RAISE(ABORT, 'no deletes: customer_messages'); END;

-- Every update of a versioned table bumps version by exactly 1.
CREATE TRIGGER actors_version_bump BEFORE UPDATE ON actors
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: actors'); END;
CREATE TRIGGER actor_permissions_version_bump BEFORE UPDATE ON actor_permissions
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: actor_permissions'); END;
CREATE TRIGGER customers_version_bump BEFORE UPDATE ON customers
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: customers'); END;
CREATE TRIGGER orders_version_bump BEFORE UPDATE ON orders
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: orders'); END;
CREATE TRIGGER approvals_version_bump BEFORE UPDATE ON approvals
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: approvals'); END;
CREATE TRIGGER change_requests_version_bump BEFORE UPDATE ON change_requests
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: change_requests'); END;

-- Single-use lock: once used, an approval / change request can never be updated again.
CREATE TRIGGER approvals_used_locked BEFORE UPDATE ON approvals
WHEN OLD.used = 1
BEGIN SELECT RAISE(ABORT, 'locked: approval already used'); END;
CREATE TRIGGER change_requests_used_locked BEFORE UPDATE ON change_requests
WHEN OLD.used = 1
BEGIN SELECT RAISE(ABORT, 'locked: change request already used'); END;

-- Orders start unrefunded; refunded_minor may only change to match the ledgers
-- (sum of refunds minus sum of reversed refunds). Decrements are therefore only
-- possible in the same transaction as a reversal row.
CREATE TRIGGER orders_insert_unrefunded BEFORE INSERT ON orders
WHEN NEW.refunded_minor <> 0
BEGIN SELECT RAISE(ABORT, 'new orders must have refunded_minor = 0'); END;
CREATE TRIGGER orders_refunded_matches_ledger BEFORE UPDATE OF refunded_minor ON orders
WHEN NEW.refunded_minor IS NOT (
  SELECT coalesce(sum(r.amount_minor), 0) FROM refunds AS r
  WHERE r.order_id = NEW.id
    AND NOT EXISTS (SELECT 1 FROM refund_reversals AS v WHERE v.refund_id = r.id))
BEGIN SELECT RAISE(ABORT, 'refunded_minor must equal refunds minus reversals'); END;

-- A refund row requires its approval to be consumed by the same decision, for the same order.
CREATE TRIGGER refunds_require_consumed_approval BEFORE INSERT ON refunds
WHEN NOT EXISTS (
  SELECT 1 FROM approvals AS a
  WHERE a.id = NEW.approval_id AND a.used = 1
    AND a.used_by_decision_id = NEW.decision_id AND a.order_id = NEW.order_id
    AND a.currency = NEW.currency AND NEW.amount_minor <= a.max_amount_minor)
BEGIN SELECT RAISE(ABORT, 'refund requires an approval consumed by the same decision'); END;

-- An address history row must record the customer's address as it is right now.
CREATE TRIGGER address_history_matches_current BEFORE INSERT ON customer_address_history
WHEN NOT EXISTS (
  SELECT 1 FROM customers AS c
  WHERE c.id = NEW.customer_id
    AND c.addr_line1 = NEW.prev_addr_line1 AND c.addr_line2 = NEW.prev_addr_line2
    AND c.city = NEW.prev_city AND c.region = NEW.prev_region
    AND c.postal_code = NEW.prev_postal_code AND c.country = NEW.prev_country)
BEGIN SELECT RAISE(ABORT, 'address history must record the current address'); END;

-- An address change requires that the customer's latest history row records the old address.
CREATE TRIGGER customers_address_change_requires_history
BEFORE UPDATE OF addr_line1, addr_line2, city, region, postal_code, country ON customers
WHEN NOT EXISTS (
  SELECT 1 FROM customer_address_history AS h
  WHERE h.customer_id = NEW.id
    AND h.rowid = (SELECT max(rowid) FROM customer_address_history WHERE customer_id = NEW.id)
    AND h.prev_addr_line1 = OLD.addr_line1 AND h.prev_addr_line2 = OLD.addr_line2
    AND h.prev_city = OLD.city AND h.prev_region = OLD.region
    AND h.prev_postal_code = OLD.postal_code AND h.prev_country = OLD.country)
BEGIN SELECT RAISE(ABORT, 'address change requires a history row recording the old address'); END;

-- An execution row requires an ALLOW write decision with the same decision_id.
CREATE TRIGGER executions_require_allow BEFORE INSERT ON executions
WHEN (SELECT final_verdict FROM decisions WHERE decision_id = NEW.decision_id) IS NOT 'ALLOW'
  OR (SELECT effect FROM decisions WHERE decision_id = NEW.decision_id) IS NOT 'write'
BEGIN SELECT RAISE(ABORT, 'execution without ALLOW write decision'); END;
