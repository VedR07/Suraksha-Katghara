"""Worker entry points for the multi-process tests (importable by spawned children)."""

from __future__ import annotations

import os
import sys
from datetime import UTC, datetime


def submit_worker(db: str, barrier, queue, proposal: str, actor: str) -> None:
    from anglers_guardrail.clock import FixedClock
    from anglers_guardrail.pipeline import Pipeline

    pipeline = Pipeline(db, clock=FixedClock(datetime(2026, 6, 1, 12, tzinfo=UTC)),
                        busy_timeout_s=20.0)
    barrier.wait()
    r = pipeline.submit(proposal, actor_id=actor, task_id=f"proc-{os.getpid()}")
    queue.put((str(r.final_verdict), r.reason_code, r.decision_id, r.audit_status))


def crash_main() -> None:
    """python workers.py <db> <stage> <proposal>: exit the process abruptly at `stage`."""
    db, stage, proposal = sys.argv[1:4]
    from anglers_guardrail.clock import FixedClock
    from anglers_guardrail.controller import controller
    from anglers_guardrail.pipeline import Pipeline

    def die(name: str) -> None:
        if name == stage:
            sys.stdout.flush()
            os._exit(17)

    controller._checkpoint = die
    Pipeline(db, clock=FixedClock(datetime(2026, 6, 1, 12, tzinfo=UTC))).submit(
        proposal, actor_id="ACT-1001", task_id="crash")
    os._exit(0)


if __name__ == "__main__":
    crash_main()
