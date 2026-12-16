"""M7.7 break checks (task scope, max_count, exact-amount approvals, replay by rules version).
Run from anywhere: uv run scripts/break_checks/m77_task_scope.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

SRC = "src/anglers_guardrail"
PREDICATES = f"{SRC}/asec/predicates.py"
CONTRACTS = f"{SRC}/asec/contracts.py"
SCOPE = f"{SRC}/schemas/scope.py"
TASK_SCOPE = f"{SRC}/task_scope.py"
SCOPE_COUNT = f"{SRC}/controller/scope_count.py"
CONTROLLER = f"{SRC}/controller/controller.py"
PROTOCOL = f"{SRC}/service/protocol.py"
SERVER = f"{SRC}/service/server.py"
PIPELINE = f"{SRC}/pipeline.py"
REPLAY = f"{SRC}/audit/replay.py"
MIGRATION = f"{SRC}/db/migrations/005_task_scopes.sql"
ECOM_PREDICATES = f"{SRC}/domains/ecommerce/predicates.py"
CORE_RULES = f"{SRC}/core_rules.py"
ENGINE = f"{SRC}/asec/engine.py"

SCOPE_TESTS = ("tests/pipeline/test_task_scope.py",)
COUNT_TESTS = ("tests/pipeline/test_task_scope_count.py",)
SCHEMA_TESTS = ("tests/schemas/test_scope.py",)
DB_TESTS = ("tests/db/test_task_scopes.py",)
SERVICE_TESTS = ("tests/service/test_service_scope.py",)
EXACT_TESTS = ("tests/pipeline/test_exact_approval.py",)
FROZEN_TESTS = ("tests/golden/test_core_rules_frozen.py",)

BREAKS = [
    Break("(1) write contracts get no scope obligations", CONTRACTS,
          '    if version < TASK_SCOPE_VERSION or contract.effect != "write":\n',
          "    if True:\n", tests=SCOPE_TESTS),
    Break("(2) the scope obligations are placed after the contract's own checks", CONTRACTS,
          "        obligations=(*contract.obligations[:lead], *obligations, "
          "*contract.obligations[lead:]),\n",
          "        obligations=(*contract.obligations, *obligations),\n", tests=SCOPE_TESTS),
    Break("(3) the operation named in the scope is not matched", PREDICATES,
          "    entries = [e for e in parsed.writes if e.op == op]\n",
          "    entries = list(parsed.writes)\n", tests=SCOPE_TESTS),
    Break("(4) the target named in the scope is not matched", PREDICATES,
          "    entries = [e for e in entries if target in e.targets]\n",
          "    entries = [e for e in entries if True or target in e.targets]\n",
          tests=SCOPE_TESTS),
    Break("(5) a limit of max accepts the value max + 1 (>= for >)", SCOPE,
          "            if limit.max is not None and value > limit.max:\n",
          "            if limit.max is not None and value > limit.max + 1:\n",
          tests=SCHEMA_TESTS + SCOPE_TESTS),
    Break("(6) an exact limit is treated as a maximum", SCOPE,
          "            if limit.exact is not None and value != limit.exact:\n",
          "            if limit.exact is not None and value > limit.exact:\n",
          tests=SCHEMA_TESTS + SCOPE_TESTS),
    Break("(7) a limited parameter that is missing or not an integer passes", SCOPE,
          "            if type(value) is not int:\n"
          '                return f"params.{name} is missing or not an integer"\n',
          "            if type(value) is not int:\n                continue\n",
          tests=SCHEMA_TESTS + SCOPE_TESTS),
    Break("(8) the task id is not given to the evidence resolver", PIPELINE,
          "                          clock=FixedClock(now), task_id=task_id)\n"
          '            latency["verify_ms"] = _ms(t)\n',
          "                          clock=FixedClock(now), task_id=None)\n"
          '            latency["verify_ms"] = _ms(t)\n', tests=SCOPE_TESTS),
    Break("(9) a stored scope may be updated", MIGRATION,
          "CREATE TRIGGER task_scopes_no_update BEFORE UPDATE ON task_scopes\n"
          "BEGIN SELECT RAISE(ABORT, 'append-only: task_scopes'); END;\n", "",
          tests=DB_TESTS),
    Break("(10) a task may be re-declared with a wider scope", TASK_SCOPE,
          "        if existing.sha256 != digest:\n", "        if False:\n", tests=DB_TESTS),
    Break("(11) a scope in a submit message is accepted instead of rejected", PROTOCOL,
          "    if set(data) - set(doc.model_fields):\n", "    if False:\n",
          tests=SERVICE_TESTS),
    Break("(12) opening a session does not declare the scope it was given", SERVER,
          "        declare_scope(self.pipeline.db_path, task_id, scope, "
          'opened_by=f"service:{client}",\n'
          "                      clock=self.pipeline.clock)\n", "        pass\n",
          tests=SERVICE_TESTS),
    Break("(21) a session can be opened without a scope", SERVER,
          "        if scope is None:\n", "        if False:\n", tests=SERVICE_TESTS),
    Break("(22) pinned evidence_refs are not compared with the proposal's", SCOPE,
          "            if refs.get(name) != pinned:\n", "            if False:\n",
          tests=SCOPE_TESTS),
    Break("(23) the ref check of the scope predicate is skipped", PREDICATES,
          "    refs = claim.get(\"evidence_refs\")\n",
          "    return _result(\"within_task_scope\", PASS, operator, shown)\n"
          "    refs = claim.get(\"evidence_refs\")\n", tests=SCOPE_TESTS),
    Break("(24) max_count counts runs of an entry whose pinned reference was not the proposal's",
          SCOPE_COUNT,
          "            and e.limit_problem(params) is None and e.ref_problem(refs) is None]",
          "            and e.limit_problem(params) is None]", tests=COUNT_TESTS),
    Break("(25) core rules version 2 is edited in place to enforce the pins", CONTRACTS,
          "    if version >= REF_PIN_VERSION:\n", "    if version >= TASK_SCOPE_VERSION:\n",
          tests=FROZEN_TESTS),
    Break("(26) the pin rules are shipped without a new rules version", CORE_RULES,
          "CURRENT_CORE_RULES_VERSION = 3\n", "CURRENT_CORE_RULES_VERSION = 2\n",
          tests=FROZEN_TESTS),
    Break("(27) version 1 (before M7.7) is changed to carry the scope rules", CONTRACTS,
          '    if version < TASK_SCOPE_VERSION or contract.effect != "write":\n',
          '    if version < 1 or contract.effect != "write":\n',

          tests=FROZEN_TESTS),
    Break("(28) every scope check records the proposal's evidence_refs (version 2 text changes)",
          ENGINE, '            if isinstance(check, Const) and check.value == "ref":\n',
          "            if isinstance(check, Const):\n", tests=FROZEN_TESTS),
    Break("(13) read_subjects is accepted although nothing enforces it", SCOPE,
          '            raise ValueError("read_subjects is not enforced in this version, '
          'so it is refused")\n', "            pass\n", tests=SCHEMA_TESTS),
    Break("(14) max_count is not checked at commit", CONTROLLER,
          "            _check_scope_count(conn, bundle, proposal, task_id)\n",
          "            pass\n", tests=COUNT_TESTS),
    Break("(15) max_count allows one run more than it says (<= for <)", SCOPE_COUNT,
          "    if any(n < e.max_count for e, n in zip(entries, executed, strict=True)):\n",
          "    if any(n <= e.max_count for e, n in zip(entries, executed, strict=True)):\n",
          tests=COUNT_TESTS),
    Break("(16) the count ignores which task ran the writes", SCOPE_COUNT,
          '" WHERE r.task_id = ? AND e.op = ?',
          '" WHERE r.task_id IS NOT NULL AND ? IS NOT NULL AND e.op = ?', tests=COUNT_TESTS),
    Break("(17) an exact-amount approval is treated as an upper bound", ECOM_PREDICATES,
          "        if a != lim:\n", "        if a > lim:\n", tests=EXACT_TESTS),
    Break("(18) an unknown approval amount mode is read as an upper bound", ECOM_PREDICATES,
          "        if m not in AMOUNT_MODES:\n", "        if False:\n", tests=EXACT_TESTS),
    Break("(19) replay does not look in the archive of earlier contract texts", CONTRACTS,
          "        old = self.archived.get(text_hash) if text_hash is not None else None\n",
          "        old = None\n", tests=EXACT_TESTS),
    Break("(20) replay judges every decision by the current core rules", REPLAY,
          '    contracts = (load_contracts(registry=registry, '
          'core_rules_version=dec["core_rules_version"])\n',
          '    contracts = (load_contracts(registry=registry)\n', tests=SCOPE_TESTS),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
