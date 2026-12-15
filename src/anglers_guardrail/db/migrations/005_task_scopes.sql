-- 005: task scopes (M7.7).
--
-- A task scope says what one task may do (see schemas/scope.py). It is declared by the operator
-- through trusted code before the agent runs, keyed by the task id, and never changes: the
-- triggers refuse UPDATE and DELETE, and the only role that can INSERT is scope_writer. Widening
-- a scope means a new task id. The table is evidence (a trusted table the resolver reads), not an
-- audit table, because a contract obligation checks the proposal against it.

CREATE TABLE task_scopes (
  id            TEXT PRIMARY KEY
                CHECK (length(id) BETWEEN 1 AND 64 AND id NOT GLOB '*[^A-Za-z0-9_.:-]*'),
  version       INTEGER NOT NULL DEFAULT 1 CHECK (version = 1),  -- append-only
  scope_json    TEXT NOT NULL CHECK (json_valid(scope_json) AND length(scope_json) <= 65536),
  scope_sha256  TEXT NOT NULL CHECK (length(scope_sha256) = 64 AND scope_sha256 NOT GLOB '*[^0-9a-f]*'),
  opened_by     TEXT NOT NULL CHECK (length(opened_by) BETWEEN 1 AND 64),
  opened_at     TEXT NOT NULL
                CHECK (opened_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z')
) STRICT;

CREATE TRIGGER task_scopes_no_update BEFORE UPDATE ON task_scopes
BEGIN SELECT RAISE(ABORT, 'append-only: task_scopes'); END;
CREATE TRIGGER task_scopes_no_delete BEFORE DELETE ON task_scopes
BEGIN SELECT RAISE(ABORT, 'append-only: task_scopes'); END;
