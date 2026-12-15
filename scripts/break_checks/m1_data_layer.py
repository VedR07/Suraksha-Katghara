"""M1 break checks (data layer). Run from anywhere: uv run scripts/break_checks/m1_data_layer.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

SQL = "src/anglers_guardrail/db/migrations/001_core.sql"
POLICY = "src/anglers_guardrail/db/access_policy.yaml"
DECISION_COLS = ("[decision_id, decided_at, effect, routed_verdict, final_verdict, reason_code, "
                 "reasons_json, tier, risk_json, contract_id, contract_hash, policy_hash, "
                 "obligations_json, evidence_json, evidence_refs_json, missing_refs_json, "
                 "latency_json, prev_hash, row_hash]")

BREAKS = [
    Break("(a) remove the approvals_used_locked trigger", SQL,
          "CREATE TRIGGER approvals_used_locked BEFORE UPDATE ON approvals\n"
          "WHEN OLD.used = 1\n"
          "BEGIN SELECT RAISE(ABORT, 'locked: approval already used'); END;\n",
          "",
          tests=("tests/db",)),
    Break("(b) allow audit_writer_conn to UPDATE decisions", POLICY,
          "    insert: [pipeline_runs, decisions, request_events]\n",
          "    insert: [pipeline_runs, decisions, request_events]\n    update:\n      decisions: "
          + DECISION_COLS + "\n",
          tests=("tests/db",)),
    Break("(c) remove the tier IS NOT NULL check", SQL,
          "OR (tier IS NOT NULL AND tier IN (0, 1)", "OR (tier IN (0, 1)",
          tests=("tests/db",)),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
