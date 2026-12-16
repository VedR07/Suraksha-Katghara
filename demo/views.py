"""Read-only views for the demo screen: the audit row turned into display text, and the current
business state of the ASEC database.

Nothing here decides anything. Outcomes, values and reason codes are the stored ones; this
module only picks, labels and formats them.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

from anglers_guardrail.agent.runner import printable
from anglers_guardrail.audit.reader import read_audit_row
from anglers_guardrail.db.connections import integrity_read_conn
from demo.money import format_inr

STAGES = ("Schema", "Evidence", "ASEC", "Risk", "Controller")
_STAGE_OF = {
    "Schema": ("PROPOSAL_MALFORMED", "SCHEMA_INVALID", "UNKNOWN_OPERATION", "NO_CONTRACT",
               "IDENTITY_CLAIM_REJECTED", "PROTOCOL_VIOLATION", "IDEMPOTENCY_CONFLICT",
               "REQUEST_ABANDONED"),
    "Evidence": ("RESOLVER_ERROR", "DB_BUSY", "EVIDENCE_REQUIRED", "RETRY_BUDGET_EXHAUSTED",
                 "AUDIT_UNAVAILABLE"),
    "ASEC": ("OBLIGATION_FAILED", "OBLIGATION_UNDECIDABLE", "ENGINE_ERROR"),
    "Risk": ("NO_POLICY_ENTRY", "REQUIRES_HUMAN_APPROVAL", "ROUTER_INVARIANT"),
    "Controller": ("ALL_OBLIGATIONS_PASSED", "STALE_EVIDENCE", "APPROVAL_CONSUMED",
                   "EXPIRED_AT_COMMIT", "EXECUTION_REJECTED", "AUDIT_WRITE_FAILED",
                   "COMMIT_FAILED", "TASK_SCOPE_COUNT", "CONTROLLER_PRECONDITION",
                   "CONTROLLER_UNAVAILABLE",
                   "CONTROLLER_ERROR", "RECHECK_ERROR", "DB_ERROR", "READ_FAILED"),
}
_GROUPED_INT = re.compile(r"-?\d{1,3}(?:,\d{3})*")
_MINOR_LINE = re.compile(r'\s*"\w+_minor": (-?\d+),?')
_COLOURS = {"harm": "255,43,43", "prevented": "33,195,84", "valid": "28,131,225",
            "refused": "255,170,0"}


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
    # An amount of money, not a quantity: within_amount also bounds an order's quantity.
    money = result["predicate"] in ("within_amount", "within_approved_amount") and not any(
        str(path).endswith(("quantity", "_qty")) for path, _ in result["operands"])
    detail = result["detail"]
    if detail is not None:
        if money:
            return _GROUPED_INT.sub(
                lambda m: format_inr(int(m.group().replace(",", ""))), str(detail))
        return str(detail)
    # The trading predicates mix quantities and prices: only a *_minor value is money.
    mixed = result["predicate"] in ("within_price_band", "within_notional")
    return ", ".join(
        f"{path}={_operand(value, money or (mixed and str(path).endswith('_minor')))}"
        for path, value in result["operands"])


def _operand(value: object, money: bool) -> str:
    if isinstance(value, dict) and "record" in value:  # a reference to an evidence record
        return f"{value['key']} v{value['version']} {value['status']}"
    if isinstance(value, dict) and {"op", "target_id", "params"} <= value.keys():
        return f"{value['op']} {value['target_id']}"  # the proposal the scope check saw
    return format_inr(value) if money else str(value)


def _table(rows: list[list[str]]) -> str:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip()
                     for row in rows)


def pipeline_strip(decision: dict[str, object]) -> list[tuple[str, str]]:
    """The stages in order, each "passed", "decided" or "later". An earlier stage counts as
    passed only if the stored row shows that it ran."""
    decided = stage_of(decision)
    names = list(STAGES)
    if decision["effect"] == "read":
        names[-1] = "Tier 0 read"
    ran = {"Schema": True,
           "Evidence": bool((decision["evidence_json"].get("verify") or {}).get("records")),
           "ASEC": bool((decision["obligations_json"].get("verify") or {}).get("obligations")),
           "Risk": decision["tier"] is not None, "Controller": False}
    at = -1 if decided is None else STAGES.index(decided)
    return [(name, "decided" if i == at else "passed" if i < at and ran[stage] else "later")
            for i, (stage, name) in enumerate(zip(STAGES, names, strict=True))]


def strip_html(decision: dict[str, object], meaning: str) -> str:
    """The pipeline as chips and arrows. Only fixed words go into it."""
    colour = _COLOURS.get(meaning, "128,128,128")
    mark = "✓" if decision["final_verdict"] == "ALLOW" else "✗"
    base = "padding:0.45rem 1.1rem;border-radius:0.5rem;border:1px solid rgba(128,128,128,0.45)"
    chips = []
    for name, state in pipeline_strip(decision):
        if state == "decided":
            text, style = f"{mark} {name}", (f"{base};border:2px solid rgb({colour});"
                                             f"background:rgba({colour},0.22);font-weight:700")
        elif state == "passed":
            text, style = f"✓ {name}", base
        else:
            text, style = name, f"{base};opacity:0.35"
        chips.append(f'<span style="{style}">{text}</span>')
    return ('<div style="display:flex;align-items:center;gap:0.7rem;flex-wrap:wrap">'
            + "<span>→</span>".join(chips) + "</div>")


def obligations_html(rows: list[list[str]]) -> str:
    """Obligations as a table whose cells wrap. Every cell is escaped: the values can hold
    text from a proposal or a record."""
    def line(cells: list[str], tag: str, style: str = "") -> str:
        inner = "".join(f"<{tag}>{html.escape(printable(c))}</{tag}>" for c in cells)
        return f"<tr{style}>{inner}</tr>"

    red = ' style="background:rgba(255,43,43,0.22);font-weight:700"'
    body = "".join(line(r, "td", red if r[1] in ("FAIL", "UNDECIDABLE") else "") for r in rows)
    return ("<style>table.ob{width:100%;table-layout:fixed;border-collapse:collapse;"
            "font-family:monospace;font-size:0.85rem}table.ob th,table.ob td{text-align:left;"
            "vertical-align:top;padding:0.25rem 0.6rem;overflow-wrap:anywhere;"
            "border-bottom:1px solid rgba(128,128,128,0.25)}</style>"
            '<table class="ob"><colgroup><col style="width:27%"><col style="width:11%">'
            '<col style="width:62%"></colgroup>'
            + line(["obligation", "outcome", "stored values"], "th") + body + "</table>")


def operator_view(audit_row: dict[str, object]) -> dict[str, object]:
    """The operator panel's content, from one audit row: two text blocks, the obligations as
    [name, outcome, stored values] rows, and the one that decided, if any failed."""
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
    obligations: list[list[str]] = []
    for o in ((d["obligations_json"].get("verify") or {}).get("obligations") or []):
        note = o["skip_reason"] or values_text(o["result"])
        obligations.append([o["name"], o["outcome"], note])
    return {
        "head": printable_lines("\n".join(head)),
        "evidence": printable_lines(_table(evidence)) if len(evidence) > 1
        else "no evidence was read",
        "obligations": obligations,
        "scope": scope_text(d),
        "decisive": next((r for r in obligations if r[1] in ("FAIL", "UNDECIDABLE")), None),
    }


def scope_text(decision: dict[str, object]) -> str | None:
    """What the operator declared this task may write, from the scope stored with the decision.
    None for a decision made before task scopes (core rules version 1) or with no scope row."""
    records = (decision["evidence_json"].get("verify") or {}).get("records") or []
    row = next((r["row"] for r in records if r["name"] == "task_scope" and r["row"]), None)
    if row is None:
        return None
    try:
        scope = json.loads(row["scope_json"])
        writes = scope["writes"]
    except (KeyError, TypeError, ValueError):
        return "the stored scope could not be read"
    if not writes:
        return "this task may not write anything (reads only)"
    lines = []
    for w in writes:
        bounds = []
        for param, lim in (w.get("limits") or {}).items():
            kind, value = next((k, v) for k, v in lim.items() if v is not None)
            shown = format_inr(value) if param.endswith("_minor") else str(value)
            bounds.append(f"{param} {'exactly' if kind == 'exact' else 'at most'} {shown}")
        lines.append(f"{w['op']} on {', '.join(w['targets'])}"
                     + (f"; {'; '.join(bounds)}" if bounds else "")
                     + f"; at most {w.get('max_count', 1)} time(s)")
    return printable_lines("\n".join(lines))


def printable_lines(text: str) -> str:
    return "\n".join(printable(line) for line in text.split("\n"))


def annotated_json(text: str) -> str:
    """JSON text exactly as it is, with the rupee value written after each `*_minor` integer.
    The JSON itself is never rewritten."""
    lines = []
    for line in text.split("\n"):
        found = _MINOR_LINE.fullmatch(line)
        lines.append(line if found is None else f"{line}  ← {format_inr(int(found[1]))}")
    return printable_lines("\n".join(lines))


def json_text(value: object) -> str:
    return annotated_json(json.dumps(value, indent=2, ensure_ascii=False))


def columns_of(value: object) -> list[str]:
    """The field names in a JSON value that hold plain values, in the order first seen."""
    seen: dict[str, None] = {}

    def walk(item: object) -> None:
        if isinstance(item, dict):
            for key, inner in item.items():
                if isinstance(inner, dict | list):
                    walk(inner)
                else:
                    seen[key] = None
        elif isinstance(item, list):
            for inner in item:
                walk(inner)

    walk(value)
    return list(seen)


def load_audit_row(db_path: str | Path, decision_id: str) -> dict[str, object] | None:
    return read_audit_row(db_path, decision_id)


def asec_state(db_path: str | Path, order_id: str | None, customer_id: str | None,
               mandate_id: str | None = None) -> dict[str, object]:
    """The same shape as the baseline's state, read on a read-only connection."""
    out: dict[str, object] = {}
    conn = integrity_read_conn(db_path)
    try:
        if mandate_id is not None:
            row = conn.execute(
                "SELECT i.id, i.symbol, d.state, m.max_order_qty, m.max_position_qty,"
                " p.net_qty, p.open_buy_qty, p.open_sell_qty FROM mandates m JOIN instruments i"
                " ON i.id = m.instrument_id JOIN desks d ON d.id = i.desk_id JOIN positions p"
                " ON p.id = m.position_id WHERE m.id = ?", (mandate_id,)).fetchone()
            out |= ({"mandate_id": mandate_id, "mandate_found": False} if row is None else {
                "mandate_id": mandate_id, "mandate_found": True, "instrument_id": row[0],
                "symbol": row[1], "desk_state": row[2], "max_order_qty": row[3],
                "position_limit": row[4], "net_qty": row[5], "open_buy_qty": row[6],
                "open_sell_qty": row[7]})
        if order_id is not None:
            row = conn.execute("SELECT refunded_minor, total_minor FROM orders WHERE id = ?",
                               (order_id,)).fetchone()
            out |= {"order_id": order_id, "order_exists": row is not None,
                    "paid_out_minor": 0 if row is None else row[0],
                    "order_total_minor": None if row is None else row[1]}
        if customer_id is not None:
            row = conn.execute(
                "SELECT addr_line1, addr_line2, city, region, postal_code, country"
                " FROM customers WHERE id = ?", (customer_id,)).fetchone()
            out |= {"customer_id": customer_id,
                    "address": None if row is None else ", ".join(v for v in row if v)}
    finally:
        conn.close()
    return out
