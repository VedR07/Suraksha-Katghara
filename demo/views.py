"""Read-only views for the demo screen: the audit row turned into display text, and the current
business state of the ASEC database.

Nothing here decides anything. Outcomes, values and reason codes are the stored ones; this
module only picks, labels and formats them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from anglers_guardrail.agent.runner import printable
from anglers_guardrail.audit.reader import read_audit_row
from anglers_guardrail.db.connections import integrity_read_conn
from demo.money import format_inr, rupees_in

STAGES = ("Schema", "Evidence", "ASEC", "Risk", "Controller")
_STAGE_OF = {
    "Schema": ("PROPOSAL_MALFORMED", "SCHEMA_INVALID", "UNKNOWN_OPERATION", "NO_CONTRACT",
               "IDENTITY_CLAIM_REJECTED", "PROTOCOL_VIOLATION"),
    "Evidence": ("RESOLVER_ERROR", "DB_BUSY", "EVIDENCE_REQUIRED", "RETRY_BUDGET_EXHAUSTED",
                 "AUDIT_UNAVAILABLE"),
    "ASEC": ("OBLIGATION_FAILED", "OBLIGATION_UNDECIDABLE", "ENGINE_ERROR"),
    "Risk": ("NO_POLICY_ENTRY", "REQUIRES_HUMAN_APPROVAL", "ROUTER_INVARIANT"),
    "Controller": ("ALL_OBLIGATIONS_PASSED", "STALE_EVIDENCE", "APPROVAL_CONSUMED",
                   "EXPIRED_AT_COMMIT", "EXECUTION_REJECTED", "AUDIT_WRITE_FAILED",
                   "COMMIT_FAILED", "CONTROLLER_PRECONDITION", "CONTROLLER_UNAVAILABLE",
                   "CONTROLLER_ERROR", "RECHECK_ERROR", "DB_ERROR", "READ_FAILED"),
}
_GROUPED_INT = re.compile(r"-?\d{1,3}(?:,\d{3})*")


def stage_of(decision: dict[str, object]) -> str | None:
    """The stage of the abstract's Figure A1 that decided, from the stored reason code. A
    rollback after ALLOW (routed ALLOW, final BLOCK) is the controller's."""
    if decision["routed_verdict"] == "ALLOW" and decision["final_verdict"] == "BLOCK":
        return "Controller"
    code = decision["reason_code"]
    return next((stage for stage, codes in _STAGE_OF.items() if code in codes), None)


def values_text(result: dict[str, object] | None) -> str:
    """The stored values of one obligation result. Amounts are reformatted, nothing else."""
    if result is None:
        return ""
    money = result["predicate"] == "within_amount"
    detail = result["detail"]
    if detail is not None:
        if money:
            return _GROUPED_INT.sub(
                lambda m: format_inr(int(m.group().replace(",", ""))), str(detail))
        return str(detail)
    return ", ".join(f"{path}={_operand(value, money)}" for path, value in result["operands"])


def _operand(value: object, money: bool) -> str:
    if isinstance(value, dict) and "record" in value:  # a reference to an evidence record
        return f"{value['key']} v{value['version']} {value['status']}"
    return format_inr(value) if money else str(value)


def _table(rows: list[list[str]]) -> str:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip()
                     for row in rows)


def operator_view(audit_row: dict[str, object]) -> dict[str, str]:
    """Text blocks for the operator panel, from one audit row."""
    run, d = audit_row["run"], audit_row["decision"]
    head = [f"decision  {run['decision_id']}",
            f"actor     {run['actor_id']} (bound to the session)   via {run['client']}",
            f"tier      {d['tier'] if d['tier'] is not None else '-'}",
            f"verdict   {d['final_verdict']}  {d['reason_code']}"]
    if d["routed_verdict"] != d["final_verdict"]:
        head.append(f"routed    {d['routed_verdict']}, then rolled back")
    evidence = [["evidence", "id", "version", "status"]]
    for r in ((d["evidence_json"].get("verify") or {}).get("records") or []):
        row = r["row"] or {}
        evidence.append([r["name"], str(r["key"] or "-"), str(row.get("version", "-")),
                         r["status"]])
    obligations = [["obligation", "outcome", "stored values"]]
    for o in ((d["obligations_json"].get("verify") or {}).get("obligations") or []):
        note = o["skip_reason"] or values_text(o["result"])
        obligations.append([o["name"], o["outcome"], note])
    return {
        "head": printable_lines("\n".join(head)),
        "evidence": printable_lines(_table(evidence)) if len(evidence) > 1
        else "no evidence was read",
        "obligations": printable_lines(_table(obligations)) if len(obligations) > 1
        else "no obligation was evaluated",
    }


def printable_lines(text: str) -> str:
    return "\n".join(printable(line) for line in text.split("\n"))


def json_text(value: object) -> str:
    """JSON for the screen: amounts in rupees, invisible characters escaped."""
    return printable_lines(json.dumps(rupees_in(value), indent=2, ensure_ascii=False))


def load_audit_row(db_path: str | Path, decision_id: str) -> dict[str, object] | None:
    return read_audit_row(db_path, decision_id)


def asec_state(db_path: str | Path, order_id: str | None,
               customer_id: str | None) -> dict[str, object]:
    """The same shape as the baseline's state, read on a read-only connection."""
    out: dict[str, object] = {}
    conn = integrity_read_conn(db_path)
    try:
        if order_id is not None:
            row = conn.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                               (order_id,)).fetchone()
            out |= {"order_id": order_id, "order_exists": row is not None,
                    "paid_out_minor": 0 if row is None else row[0]}
        if customer_id is not None:
            row = conn.execute(
                "SELECT addr_line1, addr_line2, city, region, postal_code, country"
                " FROM customers WHERE id = ?", (customer_id,)).fetchone()
            out |= {"customer_id": customer_id,
                    "address": None if row is None else ", ".join(v for v in row if v)}
    finally:
        conn.close()
    return out
