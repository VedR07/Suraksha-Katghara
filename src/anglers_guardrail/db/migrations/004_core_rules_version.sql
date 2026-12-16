-- 004: core_rules_version on decisions (M7.7).
--
-- The version of the core's mandatory rules that decided the row (anglers_guardrail/core_rules.py).
-- Replay applies the rules of the stored version, so a decision keeps replaying after the rules
-- change. Every decision made before this migration was made under version 1.

ALTER TABLE decisions ADD COLUMN core_rules_version INTEGER NOT NULL DEFAULT 1
  CHECK (core_rules_version >= 1);
