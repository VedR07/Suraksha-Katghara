-- 003: idempotency (M7.5).
--
-- request_id is made by the agent, one per logical action, and travels with the proposal. It is
-- not an identity: actor_id and task_id still come from the session. A run that claims a
-- request_id stores it with the SHA-256 of the exact proposal text. The unique index lets one
-- run per (actor_id, task_id, request_id) claim it, whatever process the run is in, so a repeat
-- of the same request finds the original run instead of starting another.
--
-- A run refused because its proposal differs from the claimed one is audited without the
-- request_id (its reasons_json names the request and the original run).

ALTER TABLE pipeline_runs ADD COLUMN request_id TEXT
  CHECK (request_id IS NULL OR (length(request_id) = 32 AND request_id NOT GLOB '*[^0-9a-f]*'));

ALTER TABLE pipeline_runs ADD COLUMN request_digest TEXT
  CHECK (request_digest IS NULL OR (length(request_digest) = 64
                                    AND request_digest NOT GLOB '*[^0-9a-f]*'));

CREATE UNIQUE INDEX pipeline_runs_request ON pipeline_runs (actor_id, task_id, request_id)
  WHERE request_id IS NOT NULL;

-- Audit: every answer given to a repeated request, and every status query. Append-only, written
-- only by the audit writer. Never evidence.
CREATE TABLE request_events (
  event_id              TEXT PRIMARY KEY
                        CHECK (event_id GLOB '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'),
  recorded_at           TEXT NOT NULL
                        CHECK (recorded_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z'),
  request_id            TEXT NOT NULL
                        CHECK (length(request_id) = 32 AND request_id NOT GLOB '*[^0-9a-f]*'),
  actor_id              TEXT NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 64),
  task_id               TEXT NOT NULL
                        CHECK (length(task_id) BETWEEN 1 AND 64 AND task_id NOT GLOB '*[^A-Za-z0-9_.:-]*'),
  original_decision_id  TEXT REFERENCES pipeline_runs(decision_id),
  kind                  TEXT NOT NULL CHECK (kind IN ('DUPLICATE_RETURNED', 'STATUS_QUERY')),
  result                TEXT NOT NULL
                        CHECK (length(result) BETWEEN 1 AND 64 AND result NOT GLOB '*[^A-Z_]*'),
  CHECK (kind <> 'DUPLICATE_RETURNED' OR original_decision_id IS NOT NULL)
) STRICT;
CREATE INDEX request_events_request ON request_events (actor_id, task_id, request_id);

CREATE TRIGGER request_events_no_update BEFORE UPDATE ON request_events
BEGIN SELECT RAISE(ABORT, 'append-only: request_events'); END;
CREATE TRIGGER request_events_no_delete BEFORE DELETE ON request_events
BEGIN SELECT RAISE(ABORT, 'append-only: request_events'); END;
