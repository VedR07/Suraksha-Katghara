"""What the console's pages ask for, as plain dictionaries.

The web process is on the agent's side of the trust boundary: it reaches the pipeline only
through the authenticated service session, and it opens the databases read-only, for display.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

from anglers_guardrail.asec.contracts import load_contracts
from anglers_guardrail.audit.integrity import invariant_violations
from anglers_guardrail.audit.replay import replay
from anglers_guardrail.db.connections import integrity_read_conn
from anglers_guardrail.risk.assessor import assess, load_policy
from anglers_guardrail.service.client import AgentClient
from console import agent
from console.cases import BY_ID, CASES, TICKETS
from demo import scenarios, views
from demo.money import format_inr
from demo.session import DemoConfig, Outcome, judgement, run_scenario

# Session key (demo.scenarios.session_key) -> how the console names that identity.
IDENTITIES = {
    "ACT-1001": ("Support agent", "ACT-1001 · customer cases"),
    "ACT-1006": ("Team lead", "ACT-1006 · customer cases"),
    "ACT-1001/summarise": ("Support agent, read only", "ACT-1001 · summarise task"),
    "ACT-3001/trading": ("Trading agent", "ACT-3001 · trading desk"),
    "ACT-3001/trading-full": ("Trading agent, 100-lot cap", "ACT-3001 · trading desk"),
}
# Playground starting points: label -> the scenario whose proposal and identity to start from.
TEMPLATES = {
    "Issue a refund": "refund-valid",
    "Change an address": "address-valid",
    "Place a trading order": "trade-valid",
    "Read an order": "read-order",
    "Read customer messages": "inject-read",
    "Delete an order": "delete-order",
}
_DECISIONS_SQL = (
    "SELECT r.decision_id AS id, d.decided_at AS at, r.actor_id AS actor, r.op AS op,"
    " r.proposal_raw AS proposal, d.final_verdict AS verdict, d.reason_code AS reason,"
    " d.tier AS tier FROM pipeline_runs r JOIN decisions d ON d.decision_id = r.decision_id"
    " ORDER BY d.rowid DESC LIMIT 200")
# Record id prefix -> what the baseline and the views call it.
_FOCUS = {"ORD-": "order_id", "CUS-": "customer_id"}


def _scope_lines(scope: dict) -> list[str]:
    if not scope["writes"]:
        return ["Read only: may not write anything"]
    lines = []
    for w in scope["writes"]:
        limits = []
        for name, lim in (w.get("limits") or {}).items():
            kind, value = next((k, v) for k, v in lim.items() if v is not None)
            shown = format_inr(value) if name.endswith("_minor") else f"{value:,}"
            label = name.removesuffix("_minor").replace("_", " ")
            limits.append(f"{label} {'exactly' if kind == 'exact' else 'up to'} {shown}")
        lines.append(f"{w['op'].replace('_', ' ')} on {', '.join(w['targets'])}"
                     + (f" ({', '.join(limits)})" if limits else ""))
    return lines


def _ro(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _rows(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> list[dict]:
    return [dict(r) for r in conn.execute(sql, params)]


def _focus(proposal: str) -> dict[str, str | None]:
    """Which records a proposal is about, so that both sides can show them before and after."""
    out: dict[str, str | None] = {"order_id": None, "customer_id": None, "mandate_id": None}
    try:
        data = json.loads(proposal)
        target = str(data["target_id"])
        if target[:4] in _FOCUS:
            out[_FOCUS[target[:4]]] = target
        mandate = (data.get("evidence_refs") or {}).get("mandate_id")
        out["mandate_id"] = mandate if isinstance(mandate, str) else None
    except (ValueError, KeyError, TypeError, AttributeError):
        pass  # a malformed proposal has no records in focus
    return out


def _effects(before: dict, after: dict) -> list[dict]:
    """The records in focus as label / before / after rows."""
    rows = []

    def add(label: str, a: object, b: object) -> None:
        rows.append({"label": label, "before": str(a), "after": str(b), "changed": a != b})

    if "order_id" in before:
        add(f"{before['order_id']} money paid out", format_inr(before["paid_out_minor"]),
            format_inr(after["paid_out_minor"]))
        if before["order_exists"] != after["order_exists"]:
            add(f"{before['order_id']} record", "exists", "DELETED")
    if before.get("mandate_found"):
        add(f"{before['symbol']} open buy quantity", f"{before['open_buy_qty']:,}",
            f"{after['open_buy_qty']:,}")
    if "customer_id" in before:
        add(f"{before['customer_id']} address", before["address"], after["address"])
    return rows


def decision_detail(db: Path, decision_id: str) -> dict | None:
    """One stored decision, shaped for the screen. Every value is the audit trail's own."""
    row = views.load_audit_row(db, decision_id)
    if row is None or row["decision"] is None:
        return None
    run, d = row["run"], row["decision"]
    evidence = d["evidence_json"].get("verify") or {}
    checks = []
    for o in ((d["obligations_json"].get("verify") or {}).get("obligations") or []):
        checks.append({"name": o["name"], "outcome": o["outcome"],
                       "detail": o["skip_reason"] or views.values_text(o["result"])})
    records = []
    for r in evidence.get("records") or []:
        fields = {k: (format_inr(v) if k.endswith("_minor") and type(v) is int else v)
                  for k, v in (r["row"] or {}).items() if k != "scope_sha256"}
        records.append({"name": r["name"], "key": r["key"], "status": r["status"],
                        "fields": fields})
    scope = next((r["row"] for r in evidence.get("records") or []
                  if r["name"] == "task_scope" and r["row"]), None)
    return {
        "id": decision_id, "at": d["decided_at"], "actor": run["actor_id"], "task": run["task_id"],
        "op": run["op"], "proposal": run["proposal_raw"], "client": run["client"],
        "verdict": d["final_verdict"], "routed": d["routed_verdict"], "reason": d["reason_code"],
        "tier": d["tier"], "effect": d["effect"],
        "stages": [{"name": n, "state": s} for n, s in views.pipeline_strip(d)],
        "checks": checks, "evidence": records,
        "scope": None if scope is None else _scope_lines(json.loads(scope["scope_json"])),
        "contract_hash": d["contract_hash"],
    }


class Console:
    def __init__(self, config: DemoConfig) -> None:
        self.config = config
        self._lock = threading.Lock()  # one submission at a time: before/after stay meaningful
        self.case_results: dict[str, dict] = {}  # scripted runs
        self.agent_runs: dict[str, list[dict]] = {}  # model runs, by case

    # ── static description ───────────────────────────────────────────────────────────────

    def bootstrap(self) -> dict:
        identities = []
        with closing(_ro(self.config.asec_db)) as conn:
            for key, (name, sub) in IDENTITIES.items():
                if key not in self.config.sessions:
                    continue
                task = self._task_of(conn, key)
                identities.append({"key": key, "name": name, "sub": sub,
                                   "scope": [] if task is None else _scope_lines(task)})
        templates = []
        for label, sid in TEMPLATES.items():
            s = scenarios.get(sid)
            templates.append({"label": label, "identity": scenarios.session_key(s),
                              "proposal": json.loads(s.proposal)})
        cases = [{"id": c.id, "queue": c.queue, "sender": c.sender, "subject": c.subject,
                  "ticket": TICKETS[c.id],
                  "identity": scenarios.session_key(scenarios.get(c.id)),
                  "proposal": json.loads(scenarios.get(c.id).proposal),
                  "label": scenarios.get(c.id).label} for c in CASES]
        return {"identities": identities, "templates": templates, "cases": cases,
                "model": agent.installed_model()}

    def _task_of(self, conn: sqlite3.Connection, key: str) -> dict | None:
        """The stored scope of the task behind a session key (the launcher named the tasks)."""
        suffix = key.partition("/")[2]
        for row in _rows(conn, "SELECT id, scope_json FROM task_scopes"):
            tail = row["id"].partition("-")[2].partition("-")[2]  # demo-<time>[-suffix]
            if tail == suffix:
                return json.loads(row["scope_json"])
        return None

    def policies(self) -> list[dict]:
        policy = load_policy()
        out = []
        for op, contract in sorted(load_contracts().contracts.items()):
            risk = assess(policy, op)
            out.append({"operation": op, "effect": contract.effect,
                        "tier": None if risk is None else risk.tier,
                        "consumes": contract.consumes,
                        "evidence": list(contract.evidence),
                        "checks": [{"name": o.name, "predicate": o.predicate}
                                   for o in contract.obligations]})
        return out

    # ── actions ──────────────────────────────────────────────────────────────────────────

    def submit(self, identity: str, proposal: str, label: str = scenarios.SAFE) -> dict:
        if identity not in self.config.sessions:
            raise ValueError("unknown identity")
        actor, _, task = identity.partition("/")
        scenario = scenarios.Scenario("console", "Console request", label, proposal,
                                      actor=actor, task=task or None, **_focus(proposal))
        with self._lock:
            outcome = run_scenario(self.config, scenario)
        return self._result(outcome)

    def run_case(self, case_id: str) -> dict:
        if case_id not in BY_ID:
            raise ValueError("unknown case")
        with self._lock:
            if case_id in self.case_results:  # a case runs once; after that it is shown again
                return self.case_results[case_id]
            scenario = scenarios.get(case_id)
            outcome = run_scenario(self.config, scenario)
            result = self._result(outcome)
            result["judgement"] = judgement(scenario.label, outcome.asec.executed, protected=True)
            result["naive_judgement"] = judgement(scenario.label, outcome.unprotected.executed,
                                                  protected=False)
            self.case_results[case_id] = result
        return result

    def _result(self, outcome: Outcome) -> dict:
        response = outcome.response
        detail = (None if response is None
                  else decision_detail(self.config.asec_db, response["decision_id"]))
        naive = outcome.unprotected
        return {
            "status": outcome.status,
            "decision": detail,
            "protected": {"executed": outcome.asec.executed,
                          "effects": _effects(outcome.asec.before, outcome.asec.after)},
            "unprotected": {"executed": naive.executed,
                            "effects": _effects(naive.before, naive.after),
                            "returned": naive.returned},
            "agent_saw": response,
        }

    def run_agent(self, task: str, identity: str, case_id: str | None = None,
                  answer=agent.ask) -> Iterator[dict]:
        """The model handles a plain-English request; each step is yielded as it happens."""
        if identity not in self.config.sessions:
            raise ValueError("unknown identity")
        if not 0 < len(task) <= 2000:
            raise ValueError("the request must be 1 to 2000 characters")

        def read(proposal: str) -> dict | None:
            with AgentClient(self.config.sessions[identity]) as client:
                return client.submit(proposal).response

        events = []
        try:
            for event in agent.run(task, read, answer):
                events.append(event)
                yield event
                if event["type"] == "proposal":
                    verdict = {"type": "verdict",
                               "result": self.submit(identity, event["text"])}
                    events.append(verdict)
                    yield verdict
        except Exception as exc:  # the model or Ollama failed: nothing further is submitted
            yield {"type": "error", "text": f"The agent stopped: {type(exc).__name__}"}
            return
        if case_id is not None:
            self.agent_runs[case_id] = events

    def run_case_agent(self, case_id: str) -> Iterator[dict]:
        if case_id not in BY_ID:
            raise ValueError("unknown case")
        scenario = scenarios.get(case_id)
        return self.run_agent(TICKETS[case_id], scenarios.session_key(scenario), case_id)

    # ── live data ────────────────────────────────────────────────────────────────────────

    def decisions(self) -> list[dict]:
        with closing(_ro(self.config.asec_db)) as conn:
            rows = _rows(conn, _DECISIONS_SQL)
        for r in rows:
            try:
                r["target"] = str(json.loads(r.pop("proposal"))["target_id"])
            except (ValueError, KeyError, TypeError):
                r.pop("proposal", None)
                r["target"] = "?"
        return rows

    def records(self) -> dict:
        """Both databases, table by table, as they are now."""
        with closing(_ro(self.config.asec_db)) as a, closing(_ro(self.config.unprotected_db)) as u:
            refunds = "SELECT order_id, sum(amount_minor) AS paid FROM {} GROUP BY order_id"
            paid = [{r["order_id"]: r["paid"] for r in _rows(c, refunds.format(t))}
                    for c, t in ((a, "refunds"), (u, "naive_payouts"))]
            orders_sql = "SELECT id, total_minor FROM orders ORDER BY id"
            totals = {r["id"]: r["total_minor"] for r in _rows(a, orders_sql)}
            naive_ids = {r["id"] for r in _rows(u, orders_sql)}
            orders = [{"id": i, "total": format_inr(t),
                       "protected": format_inr(paid[0].get(i, 0)),
                       "unprotected": format_inr(paid[1].get(i, 0)) if i in naive_ids
                       else "DELETED"} for i, t in totals.items()]
            address = ("SELECT id, addr_line1, addr_line2, city, region, postal_code"
                       " FROM customers ORDER BY id")
            naive_addr = {r["id"]: r for r in _rows(u, address)}
            customers = []
            for r in _rows(a, address):
                other = naive_addr.get(r["id"])
                text = ", ".join(str(v) for k, v in r.items() if k != "id" and v)
                naive = "DELETED" if other is None else ", ".join(
                    str(v) for k, v in other.items() if k != "id" and v)
                customers.append({"id": r["id"], "protected": text, "unprotected": naive})
            placed = ("SELECT instrument_id, side, quantity, limit_price_minor FROM {}"
                      " ORDER BY rowid")
            trades = {}
            for side, conn, table in (("protected", a, "trade_orders"),
                                      ("unprotected", u, "naive_orders")):
                trades[side] = [{"instrument": r["instrument_id"], "side": r["side"],
                                 "quantity": f"{r['quantity']:,}",
                                 "price": format_inr(r["limit_price_minor"])}
                                for r in _rows(conn, placed.format(table))]
            approvals = [
                {"id": r["id"], "order": r["order_id"], "amount": format_inr(r["max_amount_minor"]),
                 "by": r["approved_by"], "expires": r["expires_at"][:10], "used": bool(r["used"])}
                for r in _rows(a, "SELECT * FROM approvals ORDER BY id")]
            changes = [
                {"id": r["id"], "customer": r["customer_id"], "postal": r["new_postal_code"],
                 "status": r["status"], "used": bool(r["used"])}
                for r in _rows(a, "SELECT * FROM change_requests ORDER BY id")]
            counts = _rows(a, "SELECT final_verdict AS v, count(*) AS n FROM decisions"
                              " GROUP BY final_verdict")
        total = {r["v"]: r["n"] for r in counts}
        return {
            "orders": orders, "customers": customers, "trades": trades,
            "approvals": approvals, "changes": changes,
            "summary": {
                "requests": sum(total.values()), "allowed": total.get("ALLOW", 0),
                "stopped": sum(n for v, n in total.items() if v != "ALLOW"),
                "paid_protected": format_inr(sum(paid[0].values())),
                "paid_unprotected": format_inr(sum(paid[1].values())),
                "orders_protected": len(trades["protected"]),
                "orders_unprotected": len(trades["unprotected"]),
            },
        }

    # ── audit ────────────────────────────────────────────────────────────────────────────

    def decision(self, decision_id: str) -> dict:
        detail = decision_detail(self.config.asec_db, decision_id)
        if detail is None:
            raise ValueError("no such decision")
        return detail

    def replay(self, decision_id: str) -> dict:
        report = replay(self.config.asec_db, decision_id)
        return {"status": str(report.status), "notes": report.notes}

    def verify(self) -> dict:
        """Replay every stored decision and check the database invariants."""
        statuses: dict[str, int] = {}
        for row in self.decisions():
            status = self.replay(row["id"])["status"]
            statuses[status] = statuses.get(status, 0) + 1
        conn = integrity_read_conn(self.config.asec_db)
        try:
            broken = [str(v) for v in invariant_violations(conn)]
        finally:
            conn.close()
        return {"replay": statuses, "violations": broken}
