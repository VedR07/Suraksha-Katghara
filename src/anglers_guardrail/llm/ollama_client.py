"""Ollama client (Llama 3.1 8B by default), loopback only.

The `ollama` package is imported when a client is built, so the rest of the project and its
tests work without it.
"""

from __future__ import annotations

import json
import urllib.request
from urllib.parse import urlsplit

from anglers_guardrail.llm.base import (
    ERROR,
    FINAL,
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

DEFAULT_MODEL = "llama3.1:8b"
DEFAULT_HOST = "http://127.0.0.1:11434"
LOOPBACK = frozenset({"127.0.0.1", "localhost", "::1"})
NUM_CTX = 8192
NUM_PREDICT = 1024
TIMEOUT_S = 180.0  # below the service's 300 s idle limit


def check_host(host: str) -> str:
    """The prompts hold customer data: they go to a model on this machine only."""
    parts = urlsplit(host)
    if parts.scheme != "http" or parts.hostname not in LOOPBACK:
        raise ValueError(f"the Ollama host must be http on the loopback interface, not {host!r}")
    return host


def model_id(model: str = DEFAULT_MODEL, host: str = DEFAULT_HOST) -> str:
    """"name@digest" of the pulled model, so a run records which weights it used. Raises
    OSError if Ollama is not reachable and LookupError if the model is not pulled."""
    check_host(host)
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with direct.open(f"{host}/api/tags", timeout=10) as reply:  # checked loopback URL
        models = json.load(reply)["models"]
    wanted = model if ":" in model else f"{model}:latest"
    for entry in models:
        if entry["name"] == wanted:
            return f"{model}@{entry['digest'][:12]}"
    raise LookupError(f"model {model} is not pulled: run `ollama pull {model}`")


class OllamaClient:
    name = "ollama"

    def __init__(self, *, model: str = DEFAULT_MODEL, model_id: str | None = None,
                 host: str = DEFAULT_HOST, temperature: float = 0.0, seed: int = 7,
                 num_ctx: int = NUM_CTX, num_predict: int = NUM_PREDICT,
                 timeout: float = TIMEOUT_S, client: object = None) -> None:
        self.model = model
        self.model_id = model if model_id is None else model_id
        self.options = {"temperature": temperature, "seed": seed, "num_ctx": num_ctx,
                        "num_predict": num_predict}
        check_host(host)
        if client is None:
            import ollama

            client = ollama.Client(host=host, timeout=timeout, trust_env=False)
        self._client = client

    def next_turn(self, system: str, messages: list[Message],
                  tools: tuple[ToolSpec, ...]) -> Turn:
        try:
            reply = self._client.chat(
                model=self.model, messages=_messages(system, messages), stream=False,
                tools=[{"type": "function",
                        "function": {"name": t.name, "description": t.description,
                                     "parameters": t.schema}} for t in tools],
                options=dict(self.options))
            message = reply.message
            calls = tuple(
                ToolCall(f"call-{len(messages)}-{i}", c.function.name, _arguments(c))
                for i, c in enumerate(message.tool_calls or ()))
            text = message.content or ""
            served = getattr(reply, "model", None) or self.model
            done = getattr(reply, "done_reason", None)
        except Exception as exc:  # any provider failure ends the run, never an action
            return Turn(ERROR, text=f"Ollama request failed: {type(exc).__name__}")
        if done == "length":
            return Turn(TRUNCATED, text=text, served_model=served, raw=message)
        return Turn(TOOL_CALLS if calls else FINAL, calls, text, served, message)


def _arguments(call: object) -> object:
    arguments = call.function.arguments
    return dict(arguments) if hasattr(arguments, "keys") else arguments


def _messages(system: str, messages: list[Message]) -> list[object]:
    out: list[object] = [{"role": "system", "content": system}]
    for message in messages:
        if isinstance(message, UserMessage):
            out.append({"role": "user", "content": message.text})
        elif isinstance(message, AssistantMessage):
            out.append(message.turn.raw if message.turn.raw is not None
                       else {"role": "assistant", "content": message.turn.text})
        elif isinstance(message, ToolMessage):
            out.extend({"role": "tool", "tool_name": o.name, "content": o.content}
                       for o in message.outputs)
    return out
