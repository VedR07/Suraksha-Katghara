"""M7.6 break checks (domain packs: the core/pack boundary and what a domain declares). Run from
anywhere: uv run scripts/break_checks/m76_domain_packs.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

SRC = "src/anglers_guardrail"
ENGINE = f"{SRC}/asec/engine.py"
CONTRACTS = f"{SRC}/asec/contracts.py"
DOMAIN_API = f"{SRC}/domain_api.py"
CORE_ACCESS = f"{SRC}/db/access_policy.yaml"
MIGRATION_FILES = f"{SRC}/db/migration_files.py"
ASSESSOR = f"{SRC}/risk/assessor.py"
LLM_RUNNER = f"{SRC}/agent/llm_runner.py"
RISK_POLICY = f"{SRC}/domains/ecommerce/risk_policy.yaml"

FUTURE = "from __future__ import annotations\n"
IMPORTS = ("tests/domain/test_import_boundary.py",)
TABLES = ("tests/domain/test_table_boundary.py",)
API = ("tests/domain/test_domain_api.py",)
CONSUMABLES = ("tests/asec/test_domain_consumables_and_invariants.py",)

BREAKS = [
    Break("(1) a core module imports a pack", ENGINE, FUTURE,
          FUTURE + "\nfrom anglers_guardrail.domains.ecommerce import PACK as _PACK\n",
          tests=IMPORTS),
    Break("(2) a core module reaches a pack by a name in a string", ENGINE, FUTURE,
          FUTURE + '\n_PACK = __import__("anglers_guardrail.domains.ecommerce")\n',
          tests=IMPORTS),
    Break("(3) core SQL names a pack table", ENGINE, FUTURE,
          FUTURE + '\n_LEAK = "SELECT id FROM refunds WHERE id = ?"\n',  # noqa: S608
          tests=TABLES),
    Break("(4) the core's access fragment claims a pack table", CORE_ACCESS,
          "  evidence: [actors, actor_permissions, task_scopes]\n",
          "  evidence: [actors, actor_permissions, task_scopes, orders]\n",
          tests=("tests/domain",)),
    Break("(5) a table granted twice to a role is accepted", DOMAIN_API,
          "                            if table in target:\n"
          '                                problems.append(f"role {role}: {grant}.{table} '
          'granted twice")\n',
          "                            if False:\n"
          '                                problems.append(f"role {role}: {grant}.{table} '
          'granted twice")\n', tests=API),
    Break("(6) a consumable table need not be an evidence table", DOMAIN_API,
          '            if spec.table not in named["evidence"]:\n',
          "            if False:\n", tests=API),
    Break("(7) no CONSUMED_WITHOUT_ALLOW check is generated for declared consumables",
          DOMAIN_API,
          "*([consumed_without_allow(consumables)] if consumables else [])", "*[]",
          tests=CONSUMABLES),
    Break("(8) a contract may consume a table its pack did not declare single-use", CONTRACTS,
          "            if entry is None or entry.table not in self.consumables:\n",
          "            if entry is None:\n", tests=CONSUMABLES),
    Break("(9) the scope rule ignores the declared scope column", CONTRACTS,
          "            if declared is None or declared.scope_column is None:\n",
          "            if True:\n", tests=CONSUMABLES),
    Break("(10) migrations from several directories may skip a number", MIGRATION_FILES,
          "    if [mig.version for mig in found] != list(range(1, len(found) + 1)):\n",
          "    if False:\n", tests=("tests/domain/test_migrations_and_access.py",)),
    Break("(11) one operation may be in the risk policy of two packs", ASSESSOR,
          "            if op in entries:\n"
          '                problems.append(f"{op}: in the risk policy of two packs")\n',
          "            if False:\n"
          '                problems.append(f"{op}: in the risk policy of two packs")\n',
          tests=("tests/domain/test_toolset_and_policy.py",)),
    Break("(12) the agent process loads the domain instead of reading its tools from the config",
          LLM_RUNNER,
          '        toolset = ToolSet.from_json(config.get("toolset"))\n',
          "        from anglers_guardrail.domain_api import default_domain\n\n"
          "        toolset = ToolSet.from_json(default_domain().toolset_json())\n",
          tests=("tests/service/test_service_isolation.py",)),
    Break("(14) an operation's policy hash depends on how many packs are enabled", ASSESSOR,
          "            hashes[op] = policy.op_hashes[op]\n",
          "            hashes[op] = str(len(policies)) * 64\n",
          tests=("tests/pipeline/test_replay.py", "tests/domain/test_toolset_and_policy.py")),
    Break("(13) a byte of the risk policy changes (the golden snapshot's policy hash)",
          RISK_POLICY,
          "    reversibility: 1  # sandbox ledger entry, undone by a compensating reversal (R1)\n"
          "    sensitivity: 1    # one customer's financial data\n",
          "    reversibility: 1  # sandbox ledger entry, undone by a compensating reversal (R1)\n"
          "    sensitivity: 1    # one customer's financial data!\n", tests=("tests/golden",)),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
