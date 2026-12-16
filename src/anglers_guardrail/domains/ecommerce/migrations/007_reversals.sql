-- M8: reversing a refund and reverting an address change.
--
--  * reversal_approvals / revert_approvals: single-use approvals, each bound to the one record it
--    covers (a refund, an address-history row). Issued by a trusted actor other than the one who
--    uses them (the contract checks it); never created by the agent or the controller.
--  * refund_states: one row per refund ('applied' or 'reversed'), kept by triggers in the same
--    transaction as the refund / the reversal, so "is this refund already reversed" is a keyed
--    lookup at verify time instead of a late unique-constraint failure.
--  * customer_address_history.kind / revert_expires_at and customers.last_history_id: which history
--    row is the customer's latest, whether it is a change or a revert, and until when a change
--    may be reverted. Maintained by the controller's executors.

CREATE TABLE reversal_approvals (
  id                   TEXT PRIMARY KEY
                       CHECK (id GLOB 'RVA-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  refund_id            TEXT NOT NULL REFERENCES refunds(id),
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
CREATE INDEX idx_reversal_approvals_refund ON reversal_approvals(refund_id);

CREATE TABLE revert_approvals (
  id                   TEXT PRIMARY KEY
                       CHECK (id GLOB 'RVT-[0-9]*' AND substr(id, 5) NOT GLOB '*[^0-9]*' AND length(id) <= 24),
  history_id           TEXT NOT NULL REFERENCES customer_address_history(id),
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
CREATE INDEX idx_revert_approvals_history ON revert_approvals(history_id);

CREATE TRIGGER reversal_approvals_no_delete BEFORE DELETE ON reversal_approvals
BEGIN SELECT RAISE(ABORT, 'no deletes: reversal_approvals'); END;
CREATE TRIGGER revert_approvals_no_delete BEFORE DELETE ON revert_approvals
BEGIN SELECT RAISE(ABORT, 'no deletes: revert_approvals'); END;
CREATE TRIGGER reversal_approvals_version_bump BEFORE UPDATE ON reversal_approvals
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: reversal_approvals'); END;
CREATE TRIGGER revert_approvals_version_bump BEFORE UPDATE ON revert_approvals
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: revert_approvals'); END;
CREATE TRIGGER reversal_approvals_used_locked BEFORE UPDATE ON reversal_approvals
WHEN OLD.used = 1
BEGIN SELECT RAISE(ABORT, 'locked: reversal approval already used'); END;
CREATE TRIGGER revert_approvals_used_locked BEFORE UPDATE ON revert_approvals
WHEN OLD.used = 1
BEGIN SELECT RAISE(ABORT, 'locked: revert approval already used'); END;

-- One row per refund. Created with the refund, moved to 'reversed' with the reversal.
CREATE TABLE refund_states (
  id           TEXT PRIMARY KEY REFERENCES refunds(id),
  state        TEXT NOT NULL CHECK (state IN ('applied', 'reversed')),
  reversal_id  TEXT UNIQUE REFERENCES refund_reversals(id),
  version      INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  CHECK ((state = 'applied' AND reversal_id IS NULL) OR (state = 'reversed' AND reversal_id IS NOT NULL))
) STRICT;

INSERT INTO refund_states (id, state, reversal_id)
SELECT r.id, CASE WHEN v.id IS NULL THEN 'applied' ELSE 'reversed' END, v.id
FROM refunds AS r LEFT JOIN refund_reversals AS v ON v.refund_id = r.id;

CREATE TRIGGER refund_states_after_refund AFTER INSERT ON refunds
BEGIN INSERT INTO refund_states (id, state) VALUES (NEW.id, 'applied'); END;
CREATE TRIGGER refund_states_after_reversal AFTER INSERT ON refund_reversals
BEGIN
  UPDATE refund_states SET state = 'reversed', reversal_id = NEW.id, version = version + 1
  WHERE id = NEW.refund_id;
END;
CREATE TRIGGER refund_states_no_delete BEFORE DELETE ON refund_states
BEGIN SELECT RAISE(ABORT, 'no deletes: refund_states'); END;
CREATE TRIGGER refund_states_version_bump BEFORE UPDATE ON refund_states
WHEN NEW.version IS NOT OLD.version + 1
BEGIN SELECT RAISE(ABORT, 'version must increment by 1: refund_states'); END;
-- The state may only move forward, and only to match a reversal row of that refund.
CREATE TRIGGER refund_states_forward_only BEFORE UPDATE ON refund_states
WHEN NOT (OLD.state = 'applied' AND NEW.state = 'reversed' AND NEW.id = OLD.id
          AND EXISTS (SELECT 1 FROM refund_reversals AS v
                      WHERE v.id = NEW.reversal_id AND v.refund_id = NEW.id))
BEGIN SELECT RAISE(ABORT, 'refund_states: applied -> reversed only, with its reversal row'); END;

-- Address history: which row is a change or a revert, and until when a change may be reverted.
ALTER TABLE customer_address_history ADD COLUMN kind TEXT NOT NULL DEFAULT 'change'
  CHECK (kind IN ('change', 'revert'));
ALTER TABLE customer_address_history ADD COLUMN revert_expires_at TEXT
  CHECK (revert_expires_at IS NULL OR revert_expires_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z');

-- The customer's latest history row. NULL until the first change.
ALTER TABLE customers ADD COLUMN last_history_id TEXT REFERENCES customer_address_history(id);
UPDATE customers SET version = version + 1, last_history_id = (
  SELECT h.id FROM customer_address_history AS h WHERE h.customer_id = customers.id
  ORDER BY h.rowid DESC LIMIT 1)
WHERE EXISTS (SELECT 1 FROM customer_address_history AS h WHERE h.customer_id = customers.id);

-- The pointer can only name the customer's own latest history row.
CREATE TRIGGER customers_last_history_is_latest BEFORE UPDATE OF last_history_id ON customers
WHEN NEW.last_history_id IS NOT (
  SELECT h.id FROM customer_address_history AS h WHERE h.customer_id = NEW.id
  ORDER BY h.rowid DESC LIMIT 1)
BEGIN SELECT RAISE(ABORT, 'last_history_id must be the latest address history row'); END;

-- executions.consumed_table was checked against the two single-use tables that existed in the core
-- schema (approvals, change_requests). A pack that adds a single-use table (here
-- reversal_approvals, revert_approvals) needs the check to stop naming tables, so the table is
-- rebuilt with the same columns, the same triggers and a check on the name's shape only. Nothing
-- references executions, and the rows are copied unchanged.
CREATE TABLE executions_new (
  execution_id    TEXT PRIMARY KEY
                  CHECK (execution_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  decision_id     TEXT NOT NULL UNIQUE REFERENCES decisions(decision_id),
  op              TEXT NOT NULL CHECK (length(op) BETWEEN 1 AND 64),
  target_id       TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 64),
  before_json     TEXT NOT NULL CHECK (json_valid(before_json)),
  after_json      TEXT NOT NULL CHECK (json_valid(after_json)),
  consumed_table  TEXT CHECK (consumed_table IS NULL
                              OR (length(consumed_table) BETWEEN 1 AND 64
                                  AND consumed_table NOT GLOB '*[^a-z_]*')),
  consumed_id     TEXT,
  executed_at     TEXT NOT NULL
                  CHECK (executed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  CHECK ((consumed_table IS NULL) = (consumed_id IS NULL))
) STRICT;
INSERT INTO executions_new SELECT execution_id, decision_id, op, target_id, before_json, after_json,
  consumed_table, consumed_id, executed_at FROM executions;
DROP TABLE executions;
ALTER TABLE executions_new RENAME TO executions;
CREATE TRIGGER executions_no_update BEFORE UPDATE ON executions
BEGIN SELECT RAISE(ABORT, 'append-only: executions'); END;
CREATE TRIGGER executions_no_delete BEFORE DELETE ON executions
BEGIN SELECT RAISE(ABORT, 'append-only: executions'); END;
CREATE TRIGGER executions_require_allow BEFORE INSERT ON executions
WHEN (SELECT final_verdict FROM decisions WHERE decision_id = NEW.decision_id) IS NOT 'ALLOW'
  OR (SELECT effect FROM decisions WHERE decision_id = NEW.decision_id) IS NOT 'write'
BEGIN SELECT RAISE(ABORT, 'execution without ALLOW write decision'); END;
