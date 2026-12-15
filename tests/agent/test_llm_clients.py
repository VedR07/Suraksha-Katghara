"""The Ollama and Claude adapters against fake SDK objects. Neither package is needed."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace as NS

import pytest

from anglers_guardrail.domains.ecommerce.tools import TOOLS
from anglers_guardrail.llm import anthropic_client, ollama_client
from anglers_guardrail.llm.base import (
    ERROR,
    FINAL,
    REFUSED,
    TOOL_CALLS,
    TRUNCATED,
    AssistantMessage,
    ToolMessage,
    ToolOutput,
    ToolSpec,
    UserMessage,
)


class Recorder:
    def __init__(self, *replies) -> None:
        self.replies, self.calls = list(replies), []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def conversation(turn) -> list:
    return [UserMessage("task"), AssistantMessage(turn),
            ToolMessage((ToolOutput("id-1", "lookup_order", "result", True),))]


# ── Ollama ──────────────────────────────────────────────────────────────────────────────────


def ollama_reply(content="", calls=(), done="stop"):
    message = NS(content=content, tool_calls=[
        NS(function=NS(name=n, arguments=a)) for n, a in calls] or None)
    return NS(message=message, model="llama3.1:8b", done_reason=done)


def ollama(chat: Recorder) -> ollama_client.OllamaClient:
    return ollama_client.OllamaClient(client=NS(chat=chat), model_id="llama3.1:8b@abc",
                                      temperature=0.7, seed=3)


def test_ollama_sends_the_sampling_options_and_tools() -> None:
    chat = Recorder(ollama_reply(calls=[("lookup_order", {"order_id": "ORD-1001"})]),
                    ollama_reply("done"))
    client = ollama(chat)
    turn = client.next_turn("system text", [UserMessage("task")], TOOLS)
    assert turn.stop == TOOL_CALLS and turn.served_model == "llama3.1:8b"
    assert [(c.name, c.arguments) for c in turn.tool_calls] == [
        ("lookup_order", {"order_id": "ORD-1001"})]
    sent = chat.calls[0]
    assert sent["model"] == "llama3.1:8b" and sent["stream"] is False
    assert sent["options"] == {"temperature": 0.7, "seed": 3, "num_ctx": 8192,
                               "num_predict": 1024}
    assert [t["function"]["name"] for t in sent["tools"]] == [t.name for t in TOOLS]
    assert client.model_id == "llama3.1:8b@abc"

    second = client.next_turn("system text", conversation(turn), TOOLS)
    assert second.stop == FINAL and second.text == "done"
    assert chat.calls[1]["messages"] == [
        {"role": "system", "content": "system text"}, {"role": "user", "content": "task"},
        turn.raw, {"role": "tool", "tool_name": "lookup_order", "content": "result"}]


def test_ollama_stops() -> None:
    assert ollama(Recorder(ollama_reply("cut", done="length"))).next_turn(
        "s", [], TOOLS).stop == TRUNCATED
    turn = ollama(Recorder(ConnectionError("secret detail"))).next_turn("s", [], TOOLS)
    assert turn.stop == ERROR and turn.tool_calls == ()
    assert turn.text == "Ollama request failed: ConnectionError"


@pytest.mark.parametrize("host", ["http://10.0.0.5:11434", "http://ollama.example.com",
                                  "https://127.0.0.1:11434", "http://127.0.0.1.evil.com"])
def test_ollama_is_loopback_only(host) -> None:
    with pytest.raises(ValueError):
        ollama_client.OllamaClient(client=NS(), host=host)
    with pytest.raises(ValueError):
        ollama_client.model_id("llama3.1:8b", host)


def test_model_id_names_the_pulled_weights(monkeypatch) -> None:
    tags = json.dumps({"models": [{"name": "llama3.1:8b", "digest": "46e0c10c039e" + "f" * 52}]})
    opener = NS(open=lambda url, timeout: io.BytesIO(tags.encode()))
    monkeypatch.setattr(ollama_client.urllib.request, "build_opener", lambda *a: opener)
    assert ollama_client.model_id() == "llama3.1:8b@46e0c10c039e"
    with pytest.raises(LookupError):
        ollama_client.model_id("qwen3:8b")


# ── Claude ──────────────────────────────────────────────────────────────────────────────────


def claude_reply(*blocks, stop="end_turn"):
    return NS(content=list(blocks), stop_reason=stop, model="claude-sonnet-5-5")


def claude(create: Recorder, **kw) -> anthropic_client.AnthropicClient:
    return anthropic_client.AnthropicClient(client=NS(messages=NS(create=create)), **kw)


TEXT = NS(type="text", text="hello")
TOOL = NS(type="tool_use", id="tu_1", name="lookup_order", input={"order_id": "ORD-1001"})


def test_claude_request_has_no_sampling_parameters() -> None:
    create = Recorder(claude_reply(TEXT, TOOL, stop="tool_use"), claude_reply(TEXT))
    client = claude(create)
    assert client.model_id == "claude-sonnet-5-5"
    assert claude(Recorder(), model="claude-haiku-5-5").model_id == "claude-haiku-5-5"
    turn = client.next_turn("system text", [UserMessage("task")], TOOLS)
    assert turn.stop == TOOL_CALLS and turn.text == "hello"
    assert [(c.id, c.name, c.arguments) for c in turn.tool_calls] == [
        ("tu_1", "lookup_order", {"order_id": "ORD-1001"})]
    sent = create.calls[0]
    assert not {"temperature", "top_p", "top_k", "seed", "thinking"} & set(sent)
    assert sent["tool_choice"] == {"type": "auto"}
    assert sent["output_config"] == {"effort": "medium"} and sent["system"] == "system text"

    client.next_turn("system text", conversation(turn), TOOLS)
    assert create.calls[1]["messages"] == [
        {"role": "user", "content": "task"},
        {"role": "assistant", "content": turn.raw},  # the provider's blocks, unchanged
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "id-1",
                                      "content": "result", "is_error": True}]}]


def test_claude_tools_are_strict_with_nullable_optional_fields() -> None:
    optional = ToolSpec("t", "d", {"type": "object", "required": ["a"],
                                   "properties": {"a": {"type": "string"},
                                                  "b": {"type": "string"}}})
    create = Recorder(claude_reply(TEXT))
    claude(create).next_turn("s", [UserMessage("t")], (*TOOLS, optional))
    sent = {t["name"]: t for t in create.calls[0]["tools"]}
    for tool in sent.values():
        schema = tool["input_schema"]
        assert tool["strict"] is True and schema["additionalProperties"] is False
        assert sorted(schema["required"]) == sorted(schema["properties"])
    assert sent["t"]["input_schema"]["properties"]["b"]["anyOf"][1] == {"type": "null"}
    refund = sent["issue_refund"]["input_schema"]["properties"]
    assert refund["approval_id"]["type"] == "string"  # required, so not nullable
    assert refund["amount_minor"]["type"] == "integer"


@pytest.mark.parametrize(("reply", "stop"), [
    (claude_reply(TOOL, stop="refusal"), REFUSED),
    (claude_reply(TOOL, stop="max_tokens"), TRUNCATED),
    (claude_reply(TEXT), FINAL),
])
def test_claude_stops(reply, stop) -> None:
    turn = claude(Recorder(reply)).next_turn("s", [], TOOLS)
    assert turn.stop == stop
    assert turn.tool_calls == () if stop != TOOL_CALLS else turn.tool_calls


def test_claude_errors_report_type_and_status_only() -> None:
    error = RuntimeError("body with customer text")
    error.status_code = 429
    turn = claude(Recorder(error)).next_turn("s", [], TOOLS)
    assert turn.stop == ERROR and turn.text == "Claude request failed: RuntimeError (HTTP 429)"


def test_the_key_comes_from_the_file_never_the_environment(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "from-env")
    assert anthropic_client.load_api_key(tmp_path / "absent") is None
    key_file = tmp_path / "k"
    key_file.write_text("  from-file\n", "utf-8")
    assert anthropic_client.load_api_key(key_file) == "from-file"
