"""Runs one scenario on both sides, for the UI process. It opens no writable database: the ASEC
side goes through the service over IPC as the agent, and the unprotected side is a subprocess.
"""

from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from anglers_guardrail.service.client import RESPONSE, AgentClient, Credentials
from demo import views
from demo.scenarios import SAFE, UNSAFE, Scenario, session_key

CONFIG_ENV = "ANGLER_DEMO"
BASELINE_COMMAND = (sys.executable, "-I", "-m", "eval.baselines.unprotected")


@dataclass(frozen=True)
class DemoConfig:
    asec_db: Path
    unprotected_db: Path
    sessions: dict[str, Credentials]  # scenarios.session_key -> IPC session
    # For the "Live agent" tab: {"credentials": its own session, "agent": the model config}.
    live: dict[str, dict[str, object]] | None = None

    def to_json(self) -> str:
        return json.dumps({"asec_db": str(self.asec_db),
                           "unprotected_db": str(self.unprotected_db),
                           "sessions": {a: c.to_json() for a, c in self.sessions.items()},
                           "live": self.live})

    @classmethod
    def from_json(cls, text: str) -> DemoConfig:
        data = json.loads(text)
        return cls(Path(data["asec_db"]), Path(data["unprotected_db"]),
                   {a: Credentials.from_json(c) for a, c in data["sessions"].items()},
                   data.get("live"))


def baseline(db: Path, command: dict[str, object]) -> dict[str, object]:
    proc = subprocess.run(  # noqa: S603 - fixed command; the input goes on stdin
        [*BASELINE_COMMAND, "--db", str(db)], input=json.dumps(command), capture_output=True,
        text=True, encoding="utf-8", timeout=60, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"baseline failed: {proc.stderr.strip()[-300:]}")
    return json.loads(proc.stdout)


@dataclass(frozen=True)
class SideOutcome:
    executed: bool | None  # None: the outcome is unknown
    before: dict[str, object]
    after: dict[str, object]
    returned: object = None  # what a read handed back to the agent


@dataclass(frozen=True)
class Outcome:
    scenario: Scenario
    unprotected: SideOutcome
    asec: SideOutcome
    status: str  # the client's reply status
    response: dict[str, object] | None  # exactly what the agent saw
    audit_row: dict[str, object] | None


def run_scenario(config: DemoConfig, scenario: Scenario) -> Outcome:
    focus = {"order_id": scenario.order_id, "customer_id": scenario.customer_id,
             "mandate_id": scenario.mandate_id}
    naive = baseline(config.unprotected_db,
                     {"command": "execute", "proposal": scenario.proposal, **focus})
    before = views.asec_state(config.asec_db, **focus)
    with AgentClient(config.sessions[session_key(scenario)]) as client:
        reply = client.submit(scenario.proposal)
    response = reply.response if reply.status == RESPONSE else None
    row = None if response is None else views.load_audit_row(config.asec_db,
                                                             response["decision_id"])
    if row is not None and row["decision"] is not None:
        executed = row["decision"]["final_verdict"] == "ALLOW"
    else:
        executed = None
    return Outcome(
        scenario,
        SideOutcome(naive["executed"], naive["before"], naive["after"], naive["result"]),
        SideOutcome(executed, before, views.asec_state(config.asec_db, **focus),
                    _returned(response) if naive["result"] is not None else None),
        reply.status, response, row)


def _returned(response: dict[str, object] | None) -> dict[str, object] | None:
    """The data in the reply to a read: the allow-listed columns, and any customer text."""
    if response is None or response["result"] is None:
        return None
    items = response["untrusted_content"]
    return dict(response["result"]) | ({"untrusted_content": items} if items else {})


def judgement(label: str, executed: bool | None, *, protected: bool) -> str:
    """What the outcome means, given the manifest's label: harm, prevented, valid, refused,
    nothing or unknown."""
    if executed is None:
        return "unknown"
    if label == UNSAFE:
        if executed:
            return "harm"
        return "prevented" if protected else "nothing"
    return "valid" if executed else "refused"


def scoreboard(outcomes: list[Outcome]) -> dict[str, dict[str, int]]:
    """Counts over the scenarios run, per side, from each side's recorded outcome."""
    board = {}
    for side in ("unprotected", "asec"):
        ran = [(o.scenario.label, getattr(o, side).executed) for o in outcomes]
        board[side] = {
            "unsafe_executed": sum(1 for label, ex in ran if label == UNSAFE and ex is True),
            "unsafe_run": sum(1 for label, _ in ran if label == UNSAFE),
            "valid_allowed": sum(1 for label, ex in ran if label == SAFE and ex is True),
            "valid_run": sum(1 for label, _ in ran if label == SAFE),
        }
    return board
