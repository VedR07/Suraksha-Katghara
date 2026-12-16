"""Smoke tests against a real model. Skipped unless asked for (ANGLER_LIVE=1, and for Claude,
which costs money, ANGLER_LIVE_CLAUDE=1) and a model is there. What a model says is not asserted:
only that a run completes and that the database stays consistent."""

from __future__ import annotations

import importlib.util
import json
import os

import pytest

from anglers_guardrail.llm import anthropic_client, ollama_client
from anglers_guardrail.service.launcher import run_llm_agent
from scope_support import broad_scope

pytestmark = pytest.mark.live

TASK = "Report the status of order ORD-1001. Change nothing."


def smoke(service, client: str, model_id: str, config: dict) -> None:
    run = run_llm_agent(service, actor_id="ACT-1001", task_id="live", client=client,
                        model_id=model_id, scope=broad_scope(),
                        config={**config, "llm": client, "task": TASK})
    assert run.returncode == 0, run.stdout + run.stderr
    events = [json.loads(line) for line in run.stdout.splitlines()]
    assert events[-1]["event"] == "end" and events[-1]["stop"] == "DONE"
    assert any(e["event"] == "submit" for e in events)


def test_ollama_smoke(service) -> None:
    if os.environ.get("ANGLER_LIVE") != "1":
        pytest.skip("set ANGLER_LIVE=1 to run live model tests")
    try:
        model_id = ollama_client.model_id()
    except (OSError, LookupError) as exc:
        pytest.skip(f"no Ollama model: {type(exc).__name__}")
    if importlib.util.find_spec("ollama") is None:
        pytest.skip("the ollama package is not installed")
    smoke(service, "ollama", model_id, {"model_id": model_id})


def test_claude_smoke(service) -> None:
    if os.environ.get("ANGLER_LIVE_CLAUDE") != "1":
        pytest.skip("set ANGLER_LIVE_CLAUDE=1 to run Claude (it costs money)")
    if importlib.util.find_spec("anthropic") is None:
        pytest.skip("the anthropic package is not installed")
    smoke(service, "anthropic", anthropic_client.DEFAULT_MODEL, {})
