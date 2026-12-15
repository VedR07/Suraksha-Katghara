"""M7.5 break checks (idempotency, request_events). Run from anywhere:
uv run scripts/break_checks/m75_idempotency.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

SRC = "src/anglers_guardrail"
MIGRATION = f"{SRC}/db/migrations/003_request_id.sql"
POLICY = f"{SRC}/db/access_policy.yaml"
PIPELINE = f"{SRC}/pipeline.py"
READER = f"{SRC}/audit/reader.py"
INTEGRITY = f"{SRC}/audit/integrity.py"
IDEMPOTENCY = f"{SRC}/idempotency.py"
GRAPH = f"{SRC}/agent/graph.py"

IDEM = ("tests/pipeline/test_idempotency.py", "tests/service/test_service_idempotency.py")
AGENT = ("tests/agent/test_llm_graph.py",)

BREAKS = [
    Break("(1) no unique index on (actor_id, task_id, request_id)", MIGRATION,
          "CREATE UNIQUE INDEX pipeline_runs_request", "CREATE INDEX pipeline_runs_request",
          tests=("tests/db/test_migrations.py",) + IDEM),
    Break("(2) the proposal digest is not compared", PIPELINE,
          "        if found.digest != digest:\n", "        if False:\n", tests=IDEM),
    Break("(3) a duplicate runs the pipeline again", PIPELINE,
          "        if found.decided:\n            if _is_allowed_read(found):\n",
          "        if found.decided:\n            if True:\n", tests=IDEM),
    Break("(4) the lookup ignores actor_id and task_id", READER,
          "WHERE r.actor_id = ? AND r.task_id = ? AND r.request_id = ?",
          "WHERE ? IS NOT NULL AND ? IS NOT NULL AND r.request_id = ?", tests=IDEM),
    Break("(5) an unfinished request is sealed before the minimum age", PIPELINE,
          "        if age < self.request_min_age_s:\n", "        if age < 0:\n", tests=IDEM),
    Break("(6) the agent retries a write under a new request_id", GRAPH,
          '            emit({"event": "resubmit", "request_id": request_id})\n'
          "            return submit(proposal, request_id=request_id)\n",
          '            emit({"event": "resubmit", "request_id": request_id})\n'
          "            return submit(proposal, request_id=secrets.token_hex(16))\n", tests=AGENT),
    Break("(7) the agent retries a write without a request_id", GRAPH,
          '            emit({"event": "resubmit", "request_id": request_id})\n'
          "            return submit(proposal, request_id=request_id)\n",
          '            emit({"event": "resubmit", "request_id": request_id})\n'
          "            return submit(proposal)\n", tests=AGENT),
    Break("(8) the agent does not wait for a request in progress", GRAPH,
          "        pause(RECOVERY_PAUSE_S)\n", "        pass\n", tests=AGENT),
    Break("(9) a duplicate returned is not recorded", PIPELINE,
          '            self._record_event(idem.DUPLICATE_RETURNED, request_id, who["actor_id"],\n'
          '                               who["task_id"], found.decision_id, '
          "response.reason_code)\n",
          "            pass\n", tests=IDEM),
    Break("(10) a status query is not recorded", PIPELINE,
          "        self._record_event(idem.STATUS_QUERY, request_id, actor_id, task_id,\n"
          "                           None if found is None else found.decision_id, state)\n",
          "", tests=IDEM),
    Break("(11) request_events is writable by the controller", POLICY,
          "    insert: [refunds, refund_reversals, customer_address_history, decisions, "
          "executions]\n",
          "    insert: [refunds, refund_reversals, customer_address_history, decisions, "
          "executions, request_events]\n", tests=("tests/db/test_authorizer.py",)),
    Break("(12) the rebuilt answer drops the reason's message", IDEMPOTENCY,
          "        message=MESSAGES.get(reason, _DEFAULT_MESSAGE), failed_check=failed,",
          "        message=_DEFAULT_MESSAGE, failed_check=failed,", tests=IDEM),
    Break("(13) integrity ignores a duplicate that disagrees with its decision", INTEGRITY,
          "          AND e.result <> d.reason_code\"\"\",", "          AND 0\"\"\",",
          tests=("tests/audit/test_integrity_checks.py",)),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
