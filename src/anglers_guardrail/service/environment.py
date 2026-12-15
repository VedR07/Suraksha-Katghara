"""The environment an agent process is started with. No imports from the trusted side, so a
process that only starts agents (the demo UI) can use it."""

from __future__ import annotations

import os

LLM_AGENT_MODULE = "anglers_guardrail.agent.llm_runner"
# Trusted-side settings and session keys (ANGLER_*), and any API key or SDK debug logging set in
# the parent (ANTHROPIC_*).
WITHHELD_PREFIXES = ("ANGLER_", "ANTHROPIC_")


def child_environment() -> dict[str, str]:
    return {k: v for k, v in os.environ.items()
            if not k.upper().startswith(WITHHELD_PREFIXES)}
