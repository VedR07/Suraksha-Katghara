"""Scripted client: fixed turns, for tests, demos and adversarial cases.

A script is a list of turns. A turn is either a final text (a string) or a list of
[tool name, arguments] pairs.
"""

from __future__ import annotations

from anglers_guardrail.llm.base import (
    ERROR,
    FINAL,
    TOOL_CALLS,
    Message,
    ToolCall,
    ToolSpec,
    Turn,
)


class ScriptedClient:
    name = "scripted"

    def __init__(self, script: list[object], *, label: str = "script") -> None:
        self.model_id = f"script:{label}"[:128]
        self._turns = list(script)
        self._next = 0
        self.seen: list[list[Message]] = []  # the conversation at each turn, for tests

    def next_turn(self, system: str, messages: list[Message],
                  tools: tuple[ToolSpec, ...]) -> Turn:
        self.seen.append(list(messages))
        if self._next >= len(self._turns):
            return Turn(ERROR, text="the script has no more turns")
        index, self._next = self._next, self._next + 1
        step = self._turns[index]
        if isinstance(step, Turn):
            return step
        if isinstance(step, str):
            return Turn(FINAL, text=step, served_model=self.model_id)
        calls = tuple(ToolCall(f"call-{index}-{i}", name, arguments)
                      for i, (name, arguments) in enumerate(step))
        return Turn(TOOL_CALLS, calls, served_model=self.model_id)
