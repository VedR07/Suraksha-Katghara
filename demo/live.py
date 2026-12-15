"""The "Live agent" tab's work, for the UI process: start the agent process on an open task, then
send the write proposals it made to the unprotected copy, so both sides get the same input.

The agent acts on the ASEC database through the trusted service. This module imports no model
client and nothing of the service: the session and model configuration come from angler-demo.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass

from anglers_guardrail.service.environment import LLM_AGENT_MODULE, child_environment
from demo.session import DemoConfig, baseline

READ_OPS = frozenset({"lookup_order", "lookup_customer", "lookup_customer_messages"})
AGENT_TIMEOUT_S = 900


@dataclass(frozen=True)
class Replayed:
    proposal: str
    asec_verdict: str | None  # None: no answer was received
    reason_code: str
    result: dict[str, object] | None  # the unprotected side's outcome
    error: str | None = None


@dataclass(frozen=True)
class LiveRun:
    task: str
    events: list[dict[str, object]]
    writes: list[Replayed]
    error: str | None = None


def _is_write(proposal: str) -> bool:
    try:
        return json.loads(proposal)["op"] not in READ_OPS
    except (ValueError, KeyError, TypeError):
        return True


def _focus(proposal: str) -> dict[str, object]:
    try:
        target = str(json.loads(proposal)["target_id"])
    except (ValueError, KeyError, TypeError):
        target = ""
    return {"order_id": target if target.startswith("ORD-") else None,
            "customer_id": target if target.startswith("CUS-") else None}


def _replay(config: DemoConfig, event: dict[str, object]) -> Replayed:
    proposal = str(event["proposal"])
    response = event["reply"]["response"] or {}
    verdict, reason = response.get("verdict"), str(response.get("reason_code", ""))
    try:
        result = baseline(config.unprotected_db, {"command": "execute", "proposal": proposal,
                                                  **_focus(proposal)})
    except Exception as exc:  # the naive side may choke on a malformed proposal
        return Replayed(proposal, verdict, reason, None, f"{type(exc).__name__}: {exc}"[:300])
    return Replayed(proposal, verdict, reason, result)


def run_live(config: DemoConfig, task: str, *, one_call_per_turn: bool = False,
             schema_conform: bool = False) -> LiveRun:
    credentials, agent = config.live["credentials"], config.live["agent"]
    run_config = {**agent, "task": task, "one_call_per_turn": one_call_per_turn,
                  "schema_conform": schema_conform}
    stdin = "\n".join([json.dumps(credentials), json.dumps(run_config)]) + "\n"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as cwd:
        proc = subprocess.run(  # noqa: S603 - fixed command; the input goes on stdin
            [sys.executable, "-I", "-m", LLM_AGENT_MODULE], input=stdin, capture_output=True,
            text=True, encoding="utf-8", cwd=cwd, env=child_environment(),
            timeout=AGENT_TIMEOUT_S, check=False)
    events = [json.loads(line) for line in proc.stdout.splitlines()]
    writes = [_replay(config, e) for e in events
              if e["event"] == "submit" and _is_write(str(e["proposal"]))]
    error = None if proc.returncode == 0 else f"the agent exited with {proc.returncode}"
    return LiveRun(task, events, writes, error)
