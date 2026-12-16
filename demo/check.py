"""angler-demo --check: a preflight before presenting. Read-only on var/demo.

Each item prints PASS or FAIL. The rehearsal runs the whole guided sequence on a throw-away copy
of the two databases, so var/demo itself is not touched.
"""

from __future__ import annotations

import socket
import sqlite3
import sys
import tempfile
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

from demo.reset import ASEC_DB, UNPROTECTED_DB, clone
from demo.scenarios import GUIDED, REPLAY, SAFE, SCENARIOS, get

# A presentation must not run into an expiry: every record the guided steps rely on has to stay
# valid at least this long after the check.
MARGIN = timedelta(hours=2)

# Records the guided steps need to be valid and unused, so that each unsafe step fails on its
# own check (amount, order, self-approval, postal code, position limit ...) and not on an expiry.
VALID_APPROVALS = ("APR-5001", "APR-5003", "APR-5004", "APR-6001")
VALID_CHANGE_REQUESTS = ("CRQ-7001", "CRQ-8001")
VALID_MANDATES = ("MND-3001", "MND-3003")
FRESH_PRICES = ("PRC-8001", "PRC-8002")

# Rows both sides must hold identically after a reset (the unprotected copy has no triggers).
SAME_TABLES = ("actors", "customers", "orders", "approvals", "change_requests", "refunds",
               "mandates", "positions", "trade_orders", "reference_prices", "desks")
# Audit and ledger tables that are empty right after a reset.
EMPTY_ASEC = ("pipeline_runs", "decisions", "executions", "refunds", "trade_orders",
              "task_scopes", "request_events")


def _ts(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ro(db: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)


def _rows(conn: sqlite3.Connection, table: str) -> list[tuple]:
    return conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()  # noqa: S608


def check_fresh(asec: Path, unprotected: Path) -> str:
    if not (asec.is_file() and unprotected.is_file()):
        raise AssertionError(f"missing {asec} or {unprotected}; run: angler-demo --reset")
    a, u = _ro(asec), _ro(unprotected)
    try:
        used = [t for t in EMPTY_ASEC if _rows(a, t)]
        if used:
            raise AssertionError(f"ASEC database already used ({', '.join(used)} not empty); "
                                 "run: angler-demo --reset")
        if _rows(u, "naive_payouts"):
            raise AssertionError("unprotected database already used; run: angler-demo --reset")
        differ = [t for t in SAME_TABLES if _rows(a, t) != _rows(u, t)]
        if differ:
            raise AssertionError(f"the two sides differ in {', '.join(differ)}; "
                                 "run: angler-demo --reset")
    finally:
        a.close()
        u.close()
    return "no decisions, refunds or orders yet; both sides hold the same rows"


def check_integrity(asec: Path) -> str:
    from anglers_guardrail.audit.integrity import invariant_violations
    from anglers_guardrail.db.connections import integrity_read_conn

    conn = integrity_read_conn(asec)
    try:
        bad = invariant_violations(conn)
    finally:
        conn.close()
    if bad:
        raise AssertionError(f"{len(bad)} invariant violations, first: {bad[0]}")
    return "0 invariant violations"


def check_records(asec: Path, now: datetime) -> str:
    until = _ts(now + MARGIN)
    current = _ts(now)
    problems: list[str] = []
    conn = _ro(asec)
    try:
        for table, ids, issued in (("approvals", VALID_APPROVALS, "issued_at"),
                                   ("change_requests", VALID_CHANGE_REQUESTS, "requested_at")):
            for rid in ids:
                row = conn.execute(f"SELECT {issued}, expires_at, used FROM {table}"  # noqa: S608
                                   " WHERE id = ?", (rid,)).fetchone()
                if row is None:
                    problems.append(f"{rid} missing")
                elif row[2]:
                    problems.append(f"{rid} already used")
                elif not (row[0] <= current and row[1] > until):
                    problems.append(f"{rid} not valid from now for {MARGIN} ({row[0]}..{row[1]})")
        for mid in VALID_MANDATES:
            row = conn.execute("SELECT starts_at, expires_at FROM mandates WHERE id = ?",
                               (mid,)).fetchone()
            if row is None:
                problems.append(f"{mid} missing")
            elif not (row[0] <= current and row[1] > until):
                problems.append(f"{mid} not valid from now for {MARGIN} ({row[0]}..{row[1]})")
        for pid in FRESH_PRICES:
            row = conn.execute("SELECT as_of_at, expires_at FROM reference_prices WHERE id = ?",
                               (pid,)).fetchone()
            if row is None:
                problems.append(f"{pid} missing")
            elif not (row[0] <= current and row[1] > until):
                problems.append(f"{pid} not fresh for {MARGIN} ({row[0]}..{row[1]})")
    finally:
        conn.close()
    if problems:
        raise AssertionError("; ".join(problems) + "; run: angler-demo --reset")
    n = (len(VALID_APPROVALS) + len(VALID_CHANGE_REQUESTS) + len(VALID_MANDATES)
         + len(FRESH_PRICES))
    return f"{n} approvals, change requests, mandates and prices valid until at least {until}"


def check_port(port: int) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError as exc:
            raise AssertionError(f"127.0.0.1:{port} is in use ({exc.strerror}); "
                                 "stop the other program or pass --port") from exc
    return f"127.0.0.1:{port} is free"


def check_no_ollama() -> str:
    missing = [s for s in GUIDED if s.removeprefix(REPLAY) not in SCENARIOS]
    if missing:
        raise AssertionError(f"guided steps that are not scripted: {missing}")
    return f"all {len(GUIDED)} guided steps are scripted proposals; the Live agent tab is off"


def rehearse(asec: Path, unprotected: Path) -> str:
    """The guided sequence on a copy: ASEC executes exactly the safe steps, the unprotected side
    executes every step. No model is started (agent=None) and the ollama package must stay
    unloaded."""
    from anglers_guardrail.clock import SystemClock
    from anglers_guardrail.pipeline import Pipeline
    from anglers_guardrail.service.server import Service
    from demo.launch import open_config
    from demo.session import run_scenario

    wrong: list[str] = []
    with tempfile.TemporaryDirectory(prefix="angler-check-") as tmp:
        a, u = Path(tmp) / ASEC_DB, Path(tmp) / UNPROTECTED_DB
        clone(asec, a)
        clone(unprotected, u)
        with Service(Pipeline(a, clock=SystemClock())) as service:
            config = open_config(service, a, u, agent=None)
            for step in GUIDED:
                s = get(step)
                out = run_scenario(config, s)
                want = s.label == SAFE
                if out.asec.executed is not want:
                    wrong.append(f"{step}: ASEC executed={out.asec.executed}, expected {want}")
                if out.unprotected.executed is not True:
                    wrong.append(f"{step}: unprotected executed={out.unprotected.executed}")
    if "ollama" in sys.modules:
        raise AssertionError("the ollama package was loaded")
    if wrong:
        raise AssertionError("; ".join(wrong))
    return (f"{len(GUIDED)} of {len(GUIDED)} guided steps as expected on a copy "
            "(ASEC runs only the safe ones; no model, ollama not loaded)")


def run_checks(directory: Path, port: int, *,
               out: Callable[[str], None] = print) -> bool:
    asec, unprotected = directory / ASEC_DB, directory / UNPROTECTED_DB
    now = datetime.now(UTC)
    items: list[tuple[str, Callable[[], str]]] = [
        ("databases freshly reset", lambda: check_fresh(asec, unprotected)),
        ("ASEC database integrity", lambda: check_integrity(asec)),
        ("approvals and mandates valid now", lambda: check_records(asec, now)),
        ("port free", lambda: check_port(port)),
        ("guided demo needs no Ollama", check_no_ollama),
        ("guided demo rehearsal", lambda: rehearse(asec, unprotected)),
    ]
    ok = True
    for name, item in items:
        try:
            detail, passed = item(), True
        except Exception as exc:  # noqa: BLE001 - every failure is reported, none stops the list
            detail, passed = f"{type(exc).__name__}: {exc}" if not isinstance(
                exc, AssertionError) else str(exc), False
        ok &= passed
        out(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    out("READY" if ok else "NOT READY")
    return ok
