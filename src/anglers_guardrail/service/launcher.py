"""Start an agent process for one session of a running service (trusted side).

The child gets its session credentials and proposals on stdin only: nothing secret is in its
arguments or environment, every ANGLER_* and ANTHROPIC_* variable is removed (an API key or SDK
debug logging set in this process does not reach the child), its working directory is an empty
temporary folder, and Python runs isolated (-I). It is given no database path, handle or
credential. This is not containment against a hostile agent running as the same OS user (see
docs/security-model.md).
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass

from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.schemas.scope import TaskScope
from anglers_guardrail.service.client import Credentials
from anglers_guardrail.service.environment import LLM_AGENT_MODULE, child_environment
from anglers_guardrail.service.server import Service

AGENT_COMMAND = (sys.executable, "-I", "-m", "anglers_guardrail.agent.runner")
LLM_AGENT_COMMAND = (sys.executable, "-I", "-m", LLM_AGENT_MODULE)


@dataclass(frozen=True)
class AgentRun:
    returncode: int | None  # None: killed after the time limit
    stdout: str
    stderr: str


def run_agent(service: Service, *, actor_id: str, task_id: str, proposals: Sequence[str],
              command: Sequence[str] = AGENT_COMMAND, timeout: float = 300.0,
              scope: TaskScope | str | bytes | dict | None = None) -> AgentRun:
    """Open a session, run one agent process to completion, revoke the session. `scope` is
    declared by this (trusted) side before the agent starts; the agent is never told it."""
    credentials = service.open_session(actor_id=actor_id, task_id=task_id, scope=scope)
    return _run_child(service, credentials, proposals, command, timeout)


def run_llm_agent(service: Service, *, actor_id: str, task_id: str,
                  config: dict[str, object], client: str, model_id: str,
                  scenario_id: str | None = None,
                  command: Sequence[str] = LLM_AGENT_COMMAND,
                  timeout: float = 900.0,
                  scope: TaskScope | str | bytes | dict | None = None) -> AgentRun:
    """Run one open task with a model. `config` is what agent/llm_runner.py reads. `client` and
    `model_id` are recorded with every submission as what this side launched."""
    credentials = service.open_session(actor_id=actor_id, task_id=task_id, client=client,
                                       model_id=model_id, scenario_id=scenario_id,
                                       scope=scope)
    config = {"toolset": default_domain().toolset_json(), **config}
    return _run_child(service, credentials, [json.dumps(config)], command, timeout)


def _run_child(service: Service, credentials: Credentials, lines: Sequence[str],
               command: Sequence[str], timeout: float) -> AgentRun:
    stdin = "\n".join([json.dumps(credentials.to_json()), *lines]) + "\n"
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
