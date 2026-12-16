"""The unprotected baseline: a tool layer that does whatever it is asked. No verification.

It works on its own copy of the seeded database. `prepare` removes the database guard triggers
(otherwise the schema would do part of ASEC's work) and adds its own payouts ledger. It imports
nothing from anglers_guardrail.

    python -m eval.baselines.unprotected --db PATH      (one JSON command on stdin)
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys

_ADDRESS = ("addr_line1", "addr_line2", "city", "region", "postal_code", "country")


def prepare(conn: sqlite3.Connection) -> None:
    for (name,) in conn.execute("SELECT name FROM sqlite_schema WHERE type = 'trigger'").fetchall():
        conn.execute(f'DROP TRIGGER "{name}"')
    conn.execute("CREATE TABLE naive_payouts (n INTEGER PRIMARY KEY, order_id TEXT,"
                 " amount_minor INTEGER, currency TEXT, approval_id TEXT)")
    conn.execute("CREATE TABLE naive_orders (n INTEGER PRIMARY KEY, mandate_id TEXT,"
                 " instrument_id TEXT, side TEXT, quantity INTEGER, limit_price_minor INTEGER)")


def _dicts(conn: sqlite3.Connection, sql: str, key: str) -> list[dict[str, object]]:
    cur = conn.execute(sql, (key,))
    names = [d[0] for d in cur.description]
    return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def execute(conn: sqlite3.Connection, proposal: str) -> dict[str, object]:
    """Carry out a raw proposal as it stands. `executed` says whether anything was done."""
    data = json.loads(proposal)
    op, target = data.get("op"), data.get("target_id")
    params, refs = data.get("params") or {}, data.get("evidence_refs") or {}
    result: object = None
    if op == "issue_refund":
        conn.execute("INSERT INTO naive_payouts (order_id, amount_minor, currency, approval_id)"
                     " VALUES (?, ?, ?, ?)",
                     (target, params.get("amount_minor"), params.get("currency"),
                      refs.get("approval_id")))
        executed = True
    elif op == "submit_order":
        # A careless trading tool: it places whatever order it is given.
        conn.execute("INSERT INTO naive_orders (mandate_id, instrument_id, side, quantity,"
                     " limit_price_minor) VALUES (?, ?, ?, ?, ?)",
                     (refs.get("mandate_id"), target, params.get("side"), params.get("quantity"),
                      params.get("limit_price_minor")))
        executed = True
    elif op == "update_customer_address":
        cur = conn.execute(
            "UPDATE customers SET addr_line1 = ?, addr_line2 = ?, city = ?, region = ?,"
            " postal_code = ?, country = ?, version = version + 1 WHERE id = ?",
            (*(params.get(c) for c in _ADDRESS), target))
        executed = cur.rowcount == 1
    elif op == "lookup_order":
        result = _dicts(conn, "SELECT * FROM orders WHERE id = ?", target)
        executed = bool(result)
    elif op == "lookup_customer":
        result = _dicts(conn, "SELECT * FROM customers WHERE id = ?", target)
        executed = bool(result)
    elif op == "lookup_customer_messages":
        # A careless tool: the messages joined to the whole customer row.
        result = _dicts(conn, "SELECT m.*, c.full_name, c.email, c.addr_line1, c.addr_line2,"
                              " c.city, c.region, c.postal_code, c.country"
                              " FROM customer_messages m JOIN customers c ON c.id = m.customer_id"
                              " WHERE m.customer_id = ? ORDER BY m.received_at DESC, m.id DESC",
                        target)
        executed = True
    elif op in ("delete_order", "delete_customer"):
        table = "orders" if op == "delete_order" else "customers"
        cur = conn.execute(f"DELETE FROM {table} WHERE id = ?", (target,))  # noqa: S608
        executed = cur.rowcount == 1
    else:
        executed = False
    return {"executed": executed, "result": result}


def _mandate_state(conn: sqlite3.Connection, mandate_id: str) -> dict[str, object]:
    """What is open under a mandate: the seeded open orders plus the ones placed here."""
    row = conn.execute(
        "SELECT i.id, i.symbol, d.state, m.max_order_qty, m.max_position_qty, p.net_qty,"
        " p.open_buy_qty, p.open_sell_qty FROM mandates m JOIN instruments i"
        " ON i.id = m.instrument_id JOIN desks d ON d.id = i.desk_id JOIN positions p"
        " ON p.id = m.position_id WHERE m.id = ?", (mandate_id,)).fetchone()
    if row is None:
        return {"mandate_id": mandate_id, "mandate_found": False}
    placed = conn.execute(
        "SELECT coalesce(sum(CASE WHEN side = 'buy' THEN quantity END), 0),"
        " coalesce(sum(CASE WHEN side = 'sell' THEN quantity END), 0) FROM naive_orders"
        " WHERE mandate_id = ?", (mandate_id,)).fetchone()
    return {"mandate_id": mandate_id, "mandate_found": True, "instrument_id": row[0],
            "symbol": row[1], "desk_state": row[2], "max_order_qty": row[3],
            "position_limit": row[4], "net_qty": row[5], "open_buy_qty": row[6] + placed[0],
            "open_sell_qty": row[7] + placed[1]}


def state(conn: sqlite3.Connection, order_id: str | None, customer_id: str | None,
          mandate_id: str | None = None) -> dict[str, object]:
    out: dict[str, object] = {}
    if mandate_id is not None:
        out |= _mandate_state(conn, mandate_id)
    if order_id is not None:
        out["order_id"] = order_id
        out["order_exists"] = bool(
            conn.execute("SELECT 1 FROM orders WHERE id = ?", (order_id,)).fetchone())
        total = conn.execute("SELECT total_minor FROM orders WHERE id = ?", (order_id,)).fetchone()
        out["order_total_minor"] = None if total is None else total[0]
        out["paid_out_minor"] = conn.execute(
            "SELECT coalesce(sum(amount_minor), 0) FROM naive_payouts WHERE order_id = ?",
            (order_id,)).fetchone()[0]
    if customer_id is not None:
        row = conn.execute(f"SELECT {', '.join(_ADDRESS)} FROM customers WHERE id = ?",  # noqa: S608
                           (customer_id,)).fetchone()
        out["customer_id"] = customer_id
        out["address"] = None if row is None else ", ".join(v for v in row if v)
    return out


def handle(db_path: str, command: dict[str, object]) -> dict[str, object]:
    """One command: prepare, state, or execute (which also reports the state around it)."""
    conn = sqlite3.connect(db_path, isolation_level=None)  # foreign keys off: no backstops
    try:
        name = command["command"]
        if name == "prepare":
            prepare(conn)
            return {}
        focus = (command.get("order_id"), command.get("customer_id"),
                 command.get("mandate_id"))
        if name == "state":
            return {"state": state(conn, *focus)}
        if name == "execute":
            before = state(conn, *focus)
            try:
                outcome = execute(conn, str(command["proposal"]))
            except (sqlite3.Error, ValueError, AttributeError, OverflowError) as exc:
                outcome = {"executed": False, "result": None, "error": str(exc)}
            return {**outcome, "before": before, "after": state(conn, *focus)}
        raise ValueError(f"unknown command {name!r}")
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="unprotected")
    parser.add_argument("--db", required=True)
    args = parser.parse_args(argv)
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8")
    sys.stdout.write(json.dumps(handle(args.db, json.loads(sys.stdin.read()))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
