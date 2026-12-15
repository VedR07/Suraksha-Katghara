"""M2 break checks (proposals, contracts, predicates).
Run from anywhere: uv run scripts/break_checks/m2_contracts.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

CONTRACT = "src/anglers_guardrail/domains/ecommerce/contracts/issue_refund.yaml"
PREDICATES = "src/anglers_guardrail/asec/predicates.py"
LOADER = "src/anglers_guardrail/asec/contracts.py"

BREAKS = [
    Break("(1) remove approval_for_operation from the contract", CONTRACT,
          "  - name: approval_for_operation\n"
          "    predicate: matches_exactly\n"
          "    args: {actual: approval.operation, expected: {const: issue_refund}}\n",
          "",
          tests=("tests/asec",)),
    Break("(2) remove the `type(x) is int` guard", PREDICATES,
          "def _is_int(value: object) -> bool:\n    return type(value) is int\n",
          "def _is_int(value: object) -> bool:\n    return isinstance(value, int)\n",
          tests=("tests/asec",)),
    Break("(3) treat the expiry instant as still valid in current()", PREDICATES,
          '    if now >= exp:\n        return _result("current", FAIL, op, shown, "EXPIRED")\n',
          '    if now > exp:\n        return _result("current", FAIL, op, shown, "EXPIRED")\n',
          tests=("tests/asec",)),
    Break("(4) remove approver_not_actor from the contract", CONTRACT,
          "  - name: approver_not_actor\n"
          "    predicate: distinct_from\n"
          "    args: {a: approval.approved_by, b: actor.id}\n",
          "",
          tests=("tests/asec",)),
    Break("(5) ignore `at` in authorized()", PREDICATES,
          "    if at_time is not None:\n", "    if False:\n",
          tests=("tests/asec",)),
    Break("(6) disable the loader's provenance rule", LOADER,
          "        if path_arg.from_proposal and arg_spec.provenance is Provenance.TRUSTED:\n",
          "        if False:\n",
          tests=("tests/asec",)),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
