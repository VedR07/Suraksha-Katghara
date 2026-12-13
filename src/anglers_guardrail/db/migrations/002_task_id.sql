-- 002: task_id on pipeline_runs.
--
-- task_id is assigned by the trusted side (CLI flag, session, eval harness), never taken from a
-- proposal. The REQUEST_EVIDENCE retry budget (R3) is derived from the audit trail by counting
-- earlier REQUEST_EVIDENCE decisions for the same (task_id, op, target_id).

ALTER TABLE pipeline_runs ADD COLUMN task_id TEXT
  CHECK (task_id IS NULL OR (length(task_id) BETWEEN 1 AND 64
                             AND task_id NOT GLOB '*[^A-Za-z0-9_.:-]*'));

CREATE INDEX pipeline_runs_task ON pipeline_runs (task_id, op);
