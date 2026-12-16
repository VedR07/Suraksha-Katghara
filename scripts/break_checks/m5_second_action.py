"""M5 break checks (address action and Tier 0 reads): named breaks, then one per obligation of
the four new contracts. Run from anywhere: uv run scripts/break_checks/m5_second_action.py"""

from __future__ import annotations

import re
import sys

from _runner import ROOT, Break, run_breaks

SRC = "src/anglers_guardrail/"
EXECUTORS = SRC + "domains/ecommerce/executors.py"
ROUTER = SRC + "router/router.py"
PIPELINE = SRC + "pipeline.py"
TIER0 = SRC + "domains/ecommerce/reads.py"
ACCESS = SRC + "domains/ecommerce/access_policy.yaml"
RUNNER = SRC + "agent/runner.py"
INTEGRITY = SRC + "domains/ecommerce/invariants.py"
CONTRACTS = ["update_customer_address", "lookup_order", "lookup_customer",
             "lookup_customer_messages"]
PIPE = ("tests/pipeline",)

NAMED = [
    Break("(1) address executor writes the proposal's values", EXECUTORS,
          '    **{f"params.{c}": f"change_request.new_{c}" for c in _ADDRESS_COLUMNS},\n',
          '    **{f"params.{c}": CLAIM for c in _ADDRESS_COLUMNS},\n', tests=PIPE),
    Break("(2) no address history row", EXECUTORS,
          '    conn.execute(\n        "INSERT INTO customer_address_history (id, customer_id,'
          ' prev_addr_line1,"\n'
          '        " prev_addr_line2, prev_city, prev_region, prev_postal_code, prev_country,"\n'
          '        " replaced_by_decision_id, recorded_at, kind, revert_expires_at)"\n'
          '        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \'change\', ?)",',
          '    if False: conn.execute(\n        "INSERT INTO customer_address_history (id,'
          ' customer_id, prev_addr_line1,"\n'
          '        " prev_addr_line2, prev_city, prev_region, prev_postal_code, prev_country,"\n'
          '        " replaced_by_decision_id, recorded_at, kind, revert_expires_at)"\n'
          '        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, \'change\', ?)",',
          tests=PIPE),
    Break("(3) no version condition on the address update", EXECUTORS,
          '        " WHERE id = ? AND version = ?",\n'
          '        (*new.values(), history_id, customer_id, customer["version"]))',
          '        " WHERE id = ?",\n'
          "        (*new.values(), history_id, customer_id))", tests=PIPE),
    Break("(4) router allows a read at any tier", ROUTER,
          ' and risk.effect == "read" and risk.tier == 0:\n', ' and risk.effect == "read":\n',
          tests=("tests/router",)),
    Break("(5) a read is not gated on verification", ROUTER,
          "    if asec.outcome is AsecOutcome.ERROR:\n",
          '    if contract.effect == "read" and asec.evidence is not None:\n'
          '        return Routed(Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED", tier)\n'
          "    if asec.outcome is AsecOutcome.ERROR:\n", tests=PIPE),
    Break("(6) data returned after a failed audit write", PIPELINE,
          '                final, reason, read = Verdict.BLOCK, "AUDIT_WRITE_FAILED", None\n',
          "                pass\n", tests=PIPE),
    Break("(7) email added to the tier0_read allow-list", ACCESS,
          "      customers: [id, full_name]\n", "      customers: [id, full_name, email]\n",
          tests=("tests/db",)),
    Break("(8) a reader selects a column outside the allow-list", TIER0,
          '"SELECT id, full_name FROM customers', '"SELECT id, full_name, email FROM customers',
          tests=PIPE),
    Break("(9) message text put in result", TIER0,
          '    return ReadResult({"customer_id": customer_id, "truncated": more}, items,\n',
          '    return ReadResult({"customer_id": customer_id, "truncated": more,\n'
          '                       "messages": items}, items,\n', tests=PIPE),
    Break("(10) no size cap on messages", TIER0,
          "        if size > MAX_MESSAGE_BYTES:\n", "        if False:\n", tests=PIPE),
    Break("(11) no count cap on messages", TIER0,
          "MAX_MESSAGES = 10\n", "MAX_MESSAGES = 1000\n", tests=PIPE),
    Break("(12) runner prints invisible characters", RUNNER,
          '        if unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}:\n',
          "        if False:\n", tests=("tests/service",)),
    Break("(13) consumed change request without history not flagged", INTEGRITY,
          "                 AND h.customer_id = c.customer_id) <> 1",
          "                 AND h.customer_id = c.customer_id) > 1", tests=("tests/audit",)),
    Break("(14) history from a BLOCK decision not flagged", INTEGRITY,
          "LEFT JOIN decisions AS d ON d.decision_id = h.replaced_by_decision_id\n"
          "        WHERE d.final_verdict IS NOT 'ALLOW'",
          "LEFT JOIN decisions AS d ON d.decision_id = h.replaced_by_decision_id\n"
          "        WHERE d.final_verdict IS NULL", tests=("tests/audit",)),
]

_BLOCK = re.compile(r"^  - name: (\w+)\n    predicate: .*\n    args: .*\n", re.MULTILINE)


def obligation_breaks() -> list[Break]:
    """One break per obligation: delete its three-line block from the contract."""
    out = []
    for op in CONTRACTS:
        path = f"{SRC}domains/ecommerce/contracts/{op}.yaml"
        text = (ROOT / path).read_text("utf-8")
        blocks = list(_BLOCK.finditer(text))
        if len(blocks) != len(re.findall(r"^  - name: ", text, re.MULTILINE)):
            raise SystemExit(f"{op}: an obligation block is not in the expected three-line form")
        out += [Break(f"({op}) remove {m.group(1)}", path, m.group(0), "",
                      tests=("tests/asec", "tests/pipeline"))
                for m in blocks]
    return out


if __name__ == "__main__":
    sys.exit(run_breaks(NAMED + obligation_breaks()))
