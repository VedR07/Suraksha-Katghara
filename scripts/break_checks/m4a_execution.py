"""M4a break checks (risk, router, controller, audit, replay, budget). Every break must make at
least one test fail. Run from anywhere: uv run scripts/break_checks/m4a_execution.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

CONTROLLER = "src/anglers_guardrail/controller/controller.py"
RECHECK = "src/anglers_guardrail/controller/recheck.py"
EXECUTORS = "src/anglers_guardrail/domains/ecommerce/executors.py"
ROUTER = "src/anglers_guardrail/router/router.py"
ASSESSOR = "src/anglers_guardrail/risk/assessor.py"
RESULT = "src/anglers_guardrail/schemas/result.py"
PIPELINE = "src/anglers_guardrail/pipeline.py"
REPLAY = "src/anglers_guardrail/audit/replay.py"
INTEGRITY = "src/anglers_guardrail/audit/integrity.py"

BREAKS = [
    Break("(1) no engine re-run at commit (reuse the verify-time result)", CONTROLLER,
          "                engine = evaluate(contract, proposal, bundle, EvalContext(now))\n",
          "                engine = verified.engine\n",
          tests=("tests/pipeline",)),
    Break("(2) no read_set version comparison", RECHECK,
          "    if current.read_set != verified.read_set:\n", "    if False:\n",
          tests=("tests/pipeline",)),
    Break("(3) BEGIN instead of BEGIN IMMEDIATE", CONTROLLER,
          '                conn.execute("BEGIN IMMEDIATE")\n',
          '                conn.execute("BEGIN")\n',
          tests=("tests/pipeline",)),
    Break("(4) consume without the rowcount check", CONTROLLER,
          "    if cur.rowcount != 1:\n"
          '        raise _Rollback("APPROVAL_CONSUMED", {"detail": f"{table} {record.key} not '
          'consumable"})\n', "",
          tests=("tests/pipeline",)),
    Break("(5) executor writes the proposal's currency", EXECUTORS,
          '    "params.currency": "order.currency",\n', '    "params.currency": CLAIM,\n',
          tests=("tests/pipeline",)),
    Break("(6) router: missing refs before FAIL", ROUTER,
          "    if asec.outcome is AsecOutcome.FAIL:\n",
          "    if asec.engine is not None and asec.engine.missing_refs:\n"
          '        return Routed(Verdict.REQUEST_EVIDENCE, "EVIDENCE_REQUIRED", tier, {})\n'
          "    if asec.outcome is AsecOutcome.FAIL:\n",
          tests=("tests/router",)),
    Break("(7) router: no ESCALATE (Tier 2 allowed)", ROUTER,
          "        if risk.tier >= 2:\n", "        if False:\n",
          tests=("tests/router",)),
    Break("(8) assessor ignores sensitivity = 2", ASSESSOR,
          "    if sensitivity == 2 or (impact == 2 and reversibility == 2):\n",
          "    if impact == 2 and reversibility == 2:\n",
          tests=("tests/risk",)),
    Break("(9) agent response includes the predicate detail", RESULT,
          '            failed = {"obligation": d.name, "reason_code": str(d.reason_code)}\n',
          '            failed = {"obligation": d.name, "reason_code": str(d.reason_code),\n'
          '                      "detail": str(d.result.detail)}\n',
          tests=("tests/pipeline",)),
    Break("(10) no audit row after a rollback", PIPELINE,
          "                written = write_decision(\n                    self.db_path,\n",
          "                written = False and write_decision(\n"
          "                    self.db_path,\n",
          tests=("tests/pipeline",)),
    Break("(11) replay evaluates at the current time", REPLAY,
          '        at = from_ts(stored_ob["verify"]["evaluated_at"])\n',
          '        at = __import__("anglers_guardrail.clock", fromlist=["x"])'
          ".SystemClock().now()\n",
          tests=("tests/pipeline",)),
    Break("(12) INCOMPLETE minimum age off by one", INTEGRITY,
          '"WHERE d.decision_id IS NULL AND r.started_at <= ? ',
          '"WHERE d.decision_id IS NULL AND r.started_at < ? ',
          tests=("tests/audit",)),
    Break("(13) retry budget never exhausted", ROUTER,
          "        if prior_evidence_requests >= MAX_EVIDENCE_ROUNDS:\n", "        if False:\n",
          tests=("tests/router", "tests/pipeline")),
    Break("(14) a locked database reported as a generic error", CONTROLLER,
          '    return getattr(exc, "sqlite_errorcode", None) in (sqlite3.SQLITE_BUSY, '
          "sqlite3.SQLITE_LOCKED)\n", "    return False\n",
          tests=("tests/pipeline",)),
    Break("(15) task_id accepted from the proposal", PIPELINE,
          "        raw_text, lossy = _raw_text(raw)\n"
          '        ctx = {"decision_id": decision_id, "actor_id": actor_id,',
          "        try:\n"
          '            smuggled = __import__("json").loads(raw)\n'
          '            task_id = smuggled.pop("task_id", task_id)\n'
          '            raw = __import__("json").dumps(smuggled)\n'
          "        except Exception:\n"
          "            pass\n"
          "        raw_text, lossy = _raw_text(raw)\n"
          '        ctx = {"decision_id": decision_id, "actor_id": actor_id,',
          tests=("tests/pipeline",)),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
