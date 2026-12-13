"""Hard crash: the process dies (os._exit) at each step of the ALLOW transaction while holding
the write lock. Nothing changes, no decision is recorded, and the run is flagged INCOMPLETE."""

from __future__ import annotations

import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from pipeline_support import decision, refund, state

from anglers_guardrail.audit.integrity import incomplete_runs
from anglers_guardrail.db.connections import integrity_read_conn
from conftest import NOW

WORKER = Path(__file__).with_name("workers.py")


@pytest.mark.parametrize("stage", ["after_begin", "after_reread", "after_consume",
                                   "after_business_write", "after_decision_insert",
                                   "after_execution_insert", "before_commit"])
def test_crash_at_each_step(db, raw, stage) -> None:
    before = state(raw)
    proc = subprocess.run([sys.executable, str(WORKER), str(db), stage, refund()],  # noqa: S603
                          capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 17, proc.stderr
    assert state(raw) == before
    (decision_id,) = raw.execute("SELECT decision_id FROM pipeline_runs").fetchone()
    assert decision(raw, decision_id) is None
    conn = integrity_read_conn(db)
    try:
        assert incomplete_runs(conn, now=NOW + timedelta(seconds=60),
                               min_age=timedelta(seconds=60)) == [decision_id]
    finally:
        conn.close()
    # The database is usable afterwards: the same proposal now executes.
    from anglers_guardrail.clock import FixedClock
    from anglers_guardrail.pipeline import Pipeline

    r = Pipeline(db, clock=FixedClock(NOW)).submit(refund(), actor_id="ACT-1001", task_id="t")
    assert r.final_verdict == "ALLOW"
