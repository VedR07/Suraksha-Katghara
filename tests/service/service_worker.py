"""A real service process that dies (os._exit) at one stage.

python service_worker.py <db> <stage>: prints the session credentials, then serves.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path


def main() -> None:
    db, stage = sys.argv[1:3]
    from anglers_guardrail import pipeline as pipeline_module
    from anglers_guardrail.clock import FixedClock
    from anglers_guardrail.controller import controller
    from anglers_guardrail.service import server

    def die(*_args, **_kwargs) -> None:
        os._exit(17)

    if stage == "after_run_row":
        pipeline_module.verify = die
    elif stage == "before_reply":
        server._before_reply = die
    else:
        controller._checkpoint = lambda name: die() if name == stage else None

    sys.path.insert(0, str(Path(__file__).parents[1]))
    from scope_support import broad_scope, ensure_scope

    ensure_scope(db, "crash")
    clock = FixedClock(datetime(2026, 6, 1, 12, tzinfo=UTC))
    service = server.Service(pipeline_module.Pipeline(db, clock=clock))
    service.start()
    credentials = service.open_session(actor_id="ACT-1001", task_id="crash",
                                       scope=broad_scope())
    print(json.dumps(credentials.to_json()), flush=True)
    threading.Event().wait(90)
    os._exit(1)


if __name__ == "__main__":
    main()
