"""Start an agent process for one session of a running service (trusted side).

The child gets its session credentials and proposals on stdin only: nothing secret is in its
arguments or environment, every ANGLER_* variable is removed, its working directory is an empty
temporary folder, and Python runs isolated (-I). It is given no database path, handle or
credential. This is not containment against a hostile agent running as the same OS user (see
docs/security-model.md).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass

from anglers_guardrail.service.server import Service

AGENT_COMMAND = (sys.executable, "-I", "-m", "anglers_guardrail.agent.runner")


@dataclass(frozen=True)
class AgentRun:
    returncode: int | None  # None: killed after the time limit
    stdout: str
    stderr: str


def child_environment() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("ANGLER_")}


def run_agent(service: Service, *, actor_id: str, task_id: str, proposals: Sequence[str],
              command: Sequence[str] = AGENT_COMMAND, timeout: float = 300.0) -> AgentRun:
    """Open a session, run one agent process to completion, revoke the session."""
    credentials = service.open_session(actor_id=actor_id, task_id=task_id)
    stdin = "\n".join([json.dumps(credentials.to_json()), *proposals]) + "\n"
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as cwd:
            proc = subprocess.Popen(  # noqa: S603 - trusted command, no shell
                list(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, cwd=cwd, env=child_environment(), text=True,
                encoding="utf-8")
            try:
                out, err = proc.communicate(stdin, timeout=timeout)
                return AgentRun(proc.returncode, out, err)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
                return AgentRun(None, out, err)
            except BaseException:
                proc.kill()
                proc.wait()
                raise
    finally:
        service.revoke_session(credentials.session_id)
