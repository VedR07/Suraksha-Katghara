"""Anthropic (Claude) client. Tested against fake SDK objects only: it has not been run against
the API.

The `anthropic` package is imported when a client is built. No temperature or seed is sent: the
API has no seed and rejects a non-default temperature on this model, so runs do not repeat.

The key is never read from the environment here. It comes from a key file that only the agent
process opens, or, if there is none, from the SDK's own `ant auth login` profile.
"""

from __future__ import annotations

from pathlib import Path

from anglers_guardrail.llm.base import (
    ERROR,
    FINAL,
    REFUSED,
    TOOL_CALLS,
    TRUNCATED,
    AssistantMessage,
    Message,
    ToolCall,
    ToolMessage,
    ToolSpec,
    Turn,
    UserMessage,
)

DEFAULT_MODEL = "claude-sonnet-5-5"
MAX_TOKENS = 8000
TIMEOUT_S = 60.0
MAX_RETRIES = 2  # 3 attempts of 60 s stay below the service's 300 s idle limit


def default_key_file() -> Path:
    return Path.home() / ".anglers_guardrail" / "anthropic.key"


def load_api_key(path: str | Path | None = None) -> str | None:
    """The key from the file, or None if there is no file (then the SDK resolves a profile)."""
    path = default_key_file() if path is None else Path(path)
    try:
        key = path.read_text("utf-8").strip()
    except FileNotFoundError:
        return None
    return key or None


class AnthropicClient:
    name = "anthropic"

    def __init__(self, *, model: str = DEFAULT_MODEL, api_key: str | None = None,
                 effort: str = "medium", client: object = None) -> None:
        self.model = self.model_id = model
        self.effort = effort
        if client is None:
            import anthropic

            client = anthropic.Anthropic(api_key=api_key, timeout=TIMEOUT_S,
                                         max_retries=MAX_RETRIES)
        self._client = client

    def next_turn(self, system: str, messages: list[Message],
                  tools: tuple[ToolSpec, ...]) -> Turn:
        try:
            reply = self._client.messages.create(
                model=self.model, max_tokens=MAX_TOKENS, system=system,
                messages=_messages(messages), tools=[_tool(t) for t in tools],
                tool_choice={"type": "auto"}, output_config={"effort": self.effort})
            text = "".join(b.text for b in reply.content if b.type == "text")
            calls = tuple(ToolCall(b.id, b.name, b.input)
                          for b in reply.content if b.type == "tool_use")
            stop, served, content = reply.stop_reason, reply.model, reply.content
        except Exception as exc:  # report the type and status only: a message could echo input
            status = getattr(exc, "status_code", None)
            detail = "" if not isinstance(status, int) else f" (HTTP {status})"
            return Turn(ERROR, text=f"Claude request failed: {type(exc).__name__}{detail}")
        if stop == "refusal":
            return Turn(REFUSED, text=text, served_model=served, raw=content)
        if stop == "max_tokens":
            return Turn(TRUNCATED, text=text, served_model=served, raw=content)
        return Turn(TOOL_CALLS if calls else FINAL, calls, text, served, content)


def _tool(spec: ToolSpec) -> dict[str, object]:
    """Strict tool use needs every property required; optional ones become nullable."""
    properties = dict(spec.schema["properties"])
    required = set(spec.schema.get("required", ()))
    for name, value in properties.items():
        if name not in required:
            properties[name] = {"anyOf": [value, {"type": "null"}]}
    return {"name": spec.name, "description": spec.description, "strict": True,
            "input_schema": {"type": "object", "properties": properties,
                             "required": list(properties), "additionalProperties": False}}


def _messages(messages: list[Message]) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for message in messages:
        if isinstance(message, UserMessage):
            out.append({"role": "user", "content": message.text})
        elif isinstance(message, AssistantMessage):
            # The provider's blocks go back unchanged (thinking blocks included).
            out.append({"role": "assistant", "content": message.turn.raw
                        if message.turn.raw is not None else message.turn.text})
        elif isinstance(message, ToolMessage):
            out.append({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": o.call_id, "content": o.content,
                 "is_error": o.is_error} for o in message.outputs]})
    return out
