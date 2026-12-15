"""LLMClient interface for the tool-using agent. No client is trusted: whatever a model returns
is only ever a proposal for the service to verify.

The conversation is provider-neutral; each client converts it. An assistant message keeps the
whole `Turn`, so a client can send the provider's own message back unchanged (`Turn.raw`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

TOOL_CALLS = "tool_calls"
FINAL = "final"
REFUSED = "refused"
TRUNCATED = "truncated"
ERROR = "error"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    schema: dict[str, object]  # JSON Schema of the arguments


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: object  # normally a dict; anything else is submitted as it is


@dataclass(frozen=True)
class Turn:
    stop: str  # TOOL_CALLS, FINAL, REFUSED, TRUNCATED or ERROR
    tool_calls: tuple[ToolCall, ...] = ()
    text: str = ""
    served_model: str | None = None
    raw: object = None  # the provider's own message


@dataclass(frozen=True)
class ToolOutput:
    call_id: str
    name: str
    content: str
    is_error: bool = False


@dataclass(frozen=True)
class UserMessage:
    text: str


@dataclass(frozen=True)
class AssistantMessage:
    turn: Turn


@dataclass(frozen=True)
class ToolMessage:
    outputs: tuple[ToolOutput, ...]


Message = UserMessage | AssistantMessage | ToolMessage


class LLMClient(Protocol):
    name: str  # "ollama", "anthropic" or "scripted"
    model_id: str

    def next_turn(self, system: str, messages: list[Message],
                  tools: tuple[ToolSpec, ...]) -> Turn:
        """One model turn. Returns a Turn with stop=ERROR rather than raising."""
        ...
