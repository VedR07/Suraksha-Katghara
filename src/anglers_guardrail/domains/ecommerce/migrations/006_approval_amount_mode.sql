-- M7.7: an approval may name an exact amount ('exact') instead of an upper bound ('max').
-- Existing approvals keep their meaning: an upper bound.
ALTER TABLE approvals ADD COLUMN amount_mode TEXT NOT NULL DEFAULT 'max'
  CHECK (amount_mode IN ('max', 'exact'));
