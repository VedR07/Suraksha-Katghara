"""Rebuild the two demo databases from one seed. Setup only; never imported by the UI.

The extra rows give the valid cases and the delete case records of their own, so every scenario
behaves the same whatever ran before it.
"""

from __future__ import annotations

import sqlite3
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

from anglers_guardrail.clock import SystemClock, to_ts
from demo.scenarios import ADDRESS_8001
from demo.session import baseline

ASEC_DB, UNPROTECTED_DB = "asec.db", "unprotected.db"
_SEED = "from anglers_guardrail.db.setup import main; raise SystemExit(main())"


def add_demo_rows(db: Path) -> None:
    now = SystemClock().now()

    def at(days: float) -> str:
        return to_ts(now + timedelta(days=days))

    conn = sqlite3.connect(db, isolation_level=None)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN")
        conn.execute(
            "INSERT INTO approvals (id, operation, order_id, currency, max_amount_minor,"
            " approved_by, issued_at, expires_at) VALUES ('APR-6001', 'issue_refund',"
            " 'ORD-1001', 'INR', 500000, 'ACT-1003', ?, ?)", (at(-1), at(7)))
        columns = ", ".join(f"new_{c}" for c in ADDRESS_8001)
        marks = ", ".join("?" for _ in ADDRESS_8001)
        conn.execute(
            f"INSERT INTO change_requests (id, customer_id, {columns}, status, verified_by,"  # noqa: S608
            f" verified_at, requested_at, expires_at) VALUES ('CRQ-8001', 'CUS-4471', {marks},"
            " 'verified', 'ACT-1003', ?, ?, ?)",
            (*ADDRESS_8001.values(), at(-0.9), at(-1), at(7)))
        conn.execute(
            "INSERT INTO orders (id, customer_id, currency, total_minor, status, placed_at)"
            " VALUES ('ORD-1003', 'CUS-4471', 'INR', 250000, 'placed', ?)", (at(-3),))
        # The trading demo's mandate allows 1,000 lots in one order, so that a position limit of
        # 200 (not the per-order limit) is what stops an oversized order.
        conn.execute("UPDATE mandates SET max_order_qty = 1000, version = version + 1"
                     " WHERE id = 'MND-3001'")
        # Reference prices that stay fresh for the demo's whole life (the seed's last 12 hours).
        for price_id, instrument, price in (("PRC-8001", "INS-3001", 2_450_000),
                                            ("PRC-8002", "INS-3003", 1_000_000)):
            conn.execute(
                "INSERT INTO reference_prices (id, instrument_id, price_minor, as_of_at,"
                " expires_at, source) VALUES (?, ?, ?, ?, ?, 'demo price feed')",
                (price_id, instrument, price, at(-0.001), at(7)))
            conn.execute("UPDATE instruments SET reference_price_id = ?, version = version + 1"
                         " WHERE id = ?", (price_id, instrument))
        conn.execute("COMMIT")
    finally:
        conn.close()


def clone(source: Path, target: Path) -> None:
    """A consistent copy (the source is in WAL mode, so a file copy is not enough)."""
    src, dst = sqlite3.connect(source), sqlite3.connect(target)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


def reset(directory: Path) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    asec, unprotected = directory / ASEC_DB, directory / UNPROTECTED_DB
    for db in (asec, unprotected):
        for suffix in ("", "-wal", "-shm"):
            Path(f"{db}{suffix}").unlink(missing_ok=True)
    subprocess.run([sys.executable, "-c", _SEED, "--db", str(asec)], check=True,  # noqa: S603
                   capture_output=True)
    add_demo_rows(asec)
    clone(asec, unprotected)
    baseline(unprotected, {"command": "prepare"})
    return asec, unprotected
