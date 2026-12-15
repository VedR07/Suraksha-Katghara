"""The LLM agent process (M7): runs one open task with a model and submits what it proposes.

stdin, line 1: the session credentials (JSON); line 2: the run configuration (JSON):
    {"llm": "ollama"|"anthropic"|"scripted", "task": "...", "one_call_per_turn": false,
     "schema_conform": false,  (digit strings become integers where a tool says integer)
     "prompt":"guarded"|"unwarned"|"compromised" (a simulated hijacked agent),
     "model": "...", "host": "...", "temperature": 0, "seed": 7,       (ollama)
     "key_file": "...",                                                (anthropic)
     "script": [...], "script_label": "...",                           (scripted)
     "toolset": {...}}  (the tools of the enabled domain, as data: set by the launcher)
stdout: one JSON event per line. This is the agent's own account of the run: nothing reads it to
decide what happened.

The process is given no database path, handle or credential. An API key is read only here, and
is removed from everything written out.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable

from anglers_guardrail.agent.graph import run_agent_graph
from anglers_guardrail.agent.prompts import GUARDED, PROMPTS
from anglers_guardrail.agent.tools import ToolSet
from anglers_guardrail.llm.base import LLMClient
from anglers_guardrail.service.client import AgentClient, Credentials

REDACTED = "[redacted]"


def redact(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        text = text.replace(secret, REDACTED)
    return text


def build_client(config: dict[str, object], secrets: list[str]) -> LLMClient:
    """The model client for this run. A key it loads is added to `secrets`."""
    kind = config["llm"]
    if kind == "scripted":
        from anglers_guardrail.llm.scripted_client import ScriptedClient

        return ScriptedClient(config["script"],
                              label=str(config.get("script_label", "script")))
    if kind == "ollama":
        from anglers_guardrail.llm.ollama_client import OllamaClient

        options = {k: config[k] for k in ("model", "model_id", "host", "temperature", "seed")
                   if config.get(k) is not None}
        return OllamaClient(**options)
    if kind == "anthropic":
        from anglers_guardrail.llm.anthropic_client import AnthropicClient, load_api_key

        key = load_api_key(config.get("key_file"))
        if key is not None:
            secrets.append(key)
        model = {} if config.get("model") is None else {"model": config["model"]}
        return AnthropicClient(api_key=key, **model)
    raise ValueError(f"unknown llm {kind!r}")


def run(lines: list[str], out, make_client: Callable = build_client) -> int:
    credentials = Credentials.from_json(json.loads(lines[0]))
    config = json.loads(lines[1])
    secrets: list[str] = []

    def emit(event: dict[str, object]) -> None:
        # ASCII JSON: nothing a model or a customer wrote reaches the reader as a control
        # character, and one event is one line.
        out.write(redact(json.dumps(event, default=str), secrets) + "\n")
        out.flush()

    try:
        llm = make_client(config, secrets)
        toolset = ToolSet.from_json(config.get("toolset"))
        with AgentClient(credentials) as client:
            run_agent_graph(llm, client.submit, system=PROMPTS[config.get("prompt", GUARDED)],
                            task=str(config["task"]), emit=emit, toolset=toolset,
                            one_call_per_turn=config.get("one_call_per_turn") is True,
                            schema_conform=config.get("schema_conform") is True,
                            status=client.status)
    except Exception as exc:  # the type only: a message or traceback could hold the key
        emit({"event": "error", "error": type(exc).__name__})
        return 1
    return 0


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8")
    return run(sys.stdin.read().split("\n"), sys.stdout)


if __name__ == "__main__":
    sys.exit(main())
