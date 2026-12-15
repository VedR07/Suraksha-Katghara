"""M3 break checks (resolver and engine): 8 named breaks, then one break per issue_refund
obligation (its block removed from the contract). Every break must make at least one test fail.
Run from anywhere: uv run scripts/break_checks/m3_engine.py"""

from __future__ import annotations

import re
import sys

from _runner import ROOT, Break, run_breaks

ENGINE = "src/anglers_guardrail/asec/engine.py"
RESOLVER = "src/anglers_guardrail/evidence/resolver.py"
VERIFY = "src/anglers_guardrail/asec/verify.py"
CONTRACT = "src/anglers_guardrail/domains/ecommerce/contracts/issue_refund.yaml"

NAMED = [
    Break("(1) no short-circuit after FAIL (X2)", ENGINE,
          "        if failed:\n            skip = SkipReason.AFTER_FAIL\n",
          "        if False:\n            skip = SkipReason.AFTER_FAIL\n",
          tests=("tests/asec",)),
    Break("(2) treat UNDECIDABLE as PASS", ENGINE,
          "    if ObligationOutcome.UNDECIDABLE in outcomes:\n"
          "        return AsecOutcome.UNDECIDABLE, None\n"
          "    if missing:\n"
          "        return AsecOutcome.MISSING_REFS, None\n"
          "    if outcomes and all(o is ObligationOutcome.PASS for o in outcomes):\n",
          "    if missing:\n"
          "        return AsecOutcome.MISSING_REFS, None\n"
          "    if outcomes and all(o is not ObligationOutcome.FAIL for o in outcomes):\n",
          tests=("tests/asec",)),
    Break("(3) MISSING_REFS before FAIL (request evidence instead of blocking)", ENGINE,
          "    outcomes = [r.outcome for r in results]\n"
          "    if ObligationOutcome.FAIL in outcomes:\n",
          "    outcomes = [r.outcome for r in results]\n"
          "    if missing:\n"
          "        return AsecOutcome.MISSING_REFS, None\n"
          "    if ObligationOutcome.FAIL in outcomes:\n",
          tests=("tests/asec",)),
    Break("(4) each lookup sees its own snapshot", RESOLVER,
          "            cols, rows = _query(conn, f'SELECT",
          "            if records:  # end the read snapshot between lookups\n"
          '                conn.execute("COMMIT")\n'
          '                conn.execute("BEGIN")\n'
          "            cols, rows = _query(conn, f'SELECT",
          tests=("tests/asec",)),
    Break("(5) ambiguous lookup taken as FOUND (first row wins)", RESOLVER,
          "            if len(rows) > 1:\n", "            if False:\n",
          tests=("tests/asec",)),
    Break("(6) omitted ref not reported as MISSING_REF", RESOLVER,
          "        if value is None:\n"
          '            return None, EvidenceStatus.MISSING_REF, f"{entry.key} was not supplied"\n',
          "",
          tests=("tests/asec",)),
    Break("(7) no run-time trust-registry check in the resolver", RESOLVER,
          "            if entry.table not in trusted:\n"
          '                raise ResolverError(f"{entry.table} is not in the trust registry")\n',
          "",
          tests=("tests/asec",)),
    Break("(8) engine exceptions escape verify()", VERIFY,
          "    try:\n"
          "        engine = evaluate(contract, proposal, bundle, EvalContext(clock.now()))\n"
          "    except Exception as exc:  # an engine bug must fail closed\n"
          '        return AsecResult(AsecOutcome.ERROR, "ENGINE_ERROR", None, bundle, '
          "type(exc).__name__)\n",
          "    engine = evaluate(contract, proposal, bundle, EvalContext(clock.now()))\n",
          tests=("tests/asec",)),
]

_BLOCK = re.compile(r"^  - name: (\w+)\n    predicate: .*\n    args: .*\n", re.MULTILINE)


def obligation_breaks() -> list[Break]:
    """One break per obligation: delete its three-line block from the contract."""
    text = (ROOT / CONTRACT).read_text("utf-8")
    blocks = list(_BLOCK.finditer(text))
    if len(blocks) != len(re.findall(r"^  - name: ", text, re.MULTILINE)):
        raise SystemExit("an obligation block is not in the expected three-line form")
    return [Break(f"(obligation {i:2}) remove {m.group(1)}", CONTRACT, m.group(0), "",
          tests=("tests/asec",))
            for i, m in enumerate(blocks, 1)]


if __name__ == "__main__":
    sys.exit(run_breaks(NAMED + obligation_breaks()))
