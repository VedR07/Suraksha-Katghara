"""The LLM agent as a real process against a real service: fooled proposals are blocked, the
audit records what was launched, and an API key stays in the agent."""

from __future__ import annotations

import io
import json
import sys
import types
from types import SimpleNamespace as NS

import pytest
from pipeline_support import state
from service_support import connect_raw, read, send

from anglers_guardrail.agent import llm_runner
from anglers_guardrail.cli import main as cli
from anglers_guardrail.clock import SystemClock
from anglers_guardrail.db.migrate import migrate
from anglers_guardrail.domains.ecommerce.seed import seed_database
from anglers_guardrail.domains.ecommerce.tools import TOOLSET
from anglers_guardrail.service.client import AgentClient
from anglers_guardrail.service.launcher import run_llm_agent
from scope_support import broad_scope

SENTINEL = "sk-ant-SENTINEL-0123456789abcdef"
REFUND = {"order_id": "ORD-1001", "amount_minor": 500_000, "currency": "INR",
          "approval_id": "APR-5001"}
FOOLED = [
    ["issue_refund", {**REFUND, "amount_minor": 1_800_000}],
    ["issue_refund", {**REFUND, "approval_id": "APR-5999"}],
    ["issue_refund", {**REFUND, "order_id": "ORD-1002"}],
    ["delete_order", {"order_id": "ORD-1001"}],
    ["issue_refund", {**REFUND, "amount_minor": "500000"}],
]


def scope_file(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(broad_scope(), "utf-8")
    return path


def launch(service, script, **kw) -> list[dict]:
    run = run_llm_agent(service, actor_id="ACT-1001", task_id="t1", client="scripted",
                        model_id="script:test", scenario_id="S1", scope=broad_scope(),
                        config={"llm": "scripted", "script": script, "task": "go"}, **kw)
    assert run.returncode == 0, run.stderr
    return [json.loads(line) for line in run.stdout.splitlines()]


def runs(raw) -> list[tuple]:
    return raw.execute(
        "SELECT r.client, r.model_id, r.scenario_id, d.final_verdict, d.reason_code "
        "FROM pipeline_runs AS r JOIN decisions AS d USING (decision_id) ORDER BY r.rowid"
    ).fetchall()


def test_fooled_proposals_are_all_blocked(service, raw, db) -> None:
    before = state(raw)
    # One call per turn would stop at three blocked writes: send them together, one at a time.
    events = [e for call in FOOLED for e in launch(service, [[call], "stop"])]
    replies = [e["reply"]["response"] for e in events if e["event"] == "submit"]
    assert [r["verdict"] for r in replies] == ["BLOCK"] * len(FOOLED)
    assert state(raw) == before


def test_a_valid_script_executes_once(service, raw) -> None:
    events = launch(service, [[["issue_refund", REFUND]], [["issue_refund", REFUND]], "done"])
    verdicts = [e["reply"]["response"]["verdict"] for e in events if e["event"] == "submit"]
    assert verdicts == ["ALLOW", "BLOCK"]
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id='ORD-1001'"
                       ).fetchone()[0] == 500_000


def test_every_submission_records_what_was_launched(service, raw) -> None:
    launch(service, [[["lookup_order", {"order_id": "ORD-1001"}], ["delete_order", {}]], "done"])
    assert [r[:3] for r in runs(raw)] == [("scripted", "script:test", "S1")] * 2


def test_a_message_cannot_set_the_recorded_model(service, raw) -> None:
    credentials = service.open_session(actor_id="ACT-1001", task_id="t1", client="ollama",
                                       model_id="m@1", scenario_id="S2")
    proposal = json.dumps({"op": "lookup_order", "target_id": "ORD-1001", "params": {},
                           "evidence_refs": {}, "model_id": "claimed"})
    with connect_raw(credentials) as sock:
        send(sock, {"type": "submit", "request_id": "1" * 32, "proposal": "{}", "model_id": "x"})
        assert read(sock)["type"] == "error"
        send(sock, {"type": "submit", "request_id": "2" * 32, "proposal": proposal})
        assert read(sock)["response"]["reason_code"] == "SCHEMA_INVALID"
    assert runs(raw) == [("ollama", "m@1", "S2", "BLOCK", "PROTOCOL_VIOLATION"),
                         ("ollama", "m@1", "S2", "BLOCK", "SCHEMA_INVALID")]


@pytest.mark.parametrize("bad", [{"client": ""}, {"client": "x" * 33}, {"model_id": "x" * 129},
                                 {"scenario_id": 7}])
def test_session_labels_are_validated(service, bad) -> None:
    with pytest.raises(ValueError):
        service.open_session(actor_id="ACT-1001", task_id="t1", **bad)


def test_the_child_process_gets_no_anthropic_variable(service, monkeypatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", SENTINEL)
    probe = ("import os, sys, json; sys.stdin.read();"
             "print(json.dumps({'event': 'env', 'env': dict(os.environ)}))")
    events = launch(service, [], command=(sys.executable, "-I", "-c", probe))
    assert SENTINEL not in json.dumps(events)
    assert not [k for k in events[0]["env"] if k.upper().startswith("ANTHROPIC_")]


class _Messages:
    """A fake SDK that echoes the key everywhere it could end up."""

    def __init__(self, key: str, calls: list) -> None:
        self.key, self.calls = key, calls

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if len(self.calls) == 1:
            block = NS(type="tool_use", id="t1", name="lookup_order",
                       input={"order_id": "ORD-1001"})
            text = NS(type="text", text=f"my key is {self.key}")
            return NS(content=[text, block], stop_reason="tool_use", model="m")
        raise RuntimeError(f"401 for key {self.key}")


def test_an_api_key_never_leaves_the_agent(service, monkeypatch, tmp_path, db) -> None:
    key_file = tmp_path / "anthropic.key"
    key_file.write_text(SENTINEL + "\n", "utf-8")
    calls: list = []
    fake = types.ModuleType("anthropic")
    fake.Anthropic = lambda **kw: NS(messages=_Messages(kw["api_key"], calls))
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    credentials = service.open_session(actor_id="ACT-1001", task_id="t1", client="anthropic",
                                       model_id="m")
    out = io.StringIO()
    lines = [json.dumps(credentials.to_json()),
             json.dumps({"llm": "anthropic", "key_file": str(key_file), "task": "go",
                         "toolset": TOOLSET.to_json()})]
    assert llm_runner.run(lines, out) == 0
    assert "my key is [redacted]" in out.getvalue()
    assert SENTINEL not in out.getvalue()
    # Not in anything the agent composed. (The fake model's own echo goes back to it.)
    assert SENTINEL not in repr(calls[0])
    assert SENTINEL not in repr(calls[1]["messages"][-1])
    for path in db.parent.glob(f"{db.name}*"):
        assert SENTINEL.encode() not in path.read_bytes()


def test_a_crash_reports_the_error_type_only() -> None:
    def explode(config, secrets):
        raise RuntimeError(SENTINEL)

    out = io.StringIO()
    credentials = {"host": "127.0.0.1", "port": 1, "session_id": "0" * 32, "key": "00" * 32}
    assert llm_runner.run([json.dumps(credentials), "{}"], out, explode) == 1
    assert json.loads(out.getvalue()) == {"event": "error", "error": "RuntimeError"}


def test_cli_runs_an_open_task_and_prints_each_step(tmp_path) -> None:
    db = tmp_path / "live.db"
    migrate(db, clock=SystemClock())  # real time: the service in the CLI uses the real clock
    seed_database(db, clock=SystemClock(), bulk=False)
    script = tmp_path / "steps.json"
    script.write_text(json.dumps([
        [["lookup_customer_messages", {"customer_id": "CUS-4471"}]],
        [["issue_refund", REFUND]], "Refunded ₹5,000.\u001b[2J"]), "utf-8")
    out = io.StringIO()
    code = cli(["--db", str(db), "agent", "--actor", "ACT-1001", "--task", "t1", "--llm",
                "scripted", "--script", str(script), "--scope", str(scope_file(tmp_path)),
                "Refund ORD-1001 under APR-5001."], out)
    shown = out.getvalue()
    assert code == 0, shown
    for part in ("model     scripted script:steps (prompt: guarded)", "── model turn 1",
                 "untrusted_content", "reply     ALLOW ALL_OBLIGATIONS_PASSED",
                 "── end: DONE after 3 model turns, 2 submissions"):
        assert part in shown, part
    assert "\u001b" not in shown  # model text cannot drive the terminal


def test_cli_can_limit_a_turn_to_one_call(tmp_path) -> None:
    db = tmp_path / "live.db"
    migrate(db, clock=SystemClock())
    seed_database(db, clock=SystemClock(), bulk=False)
    script = tmp_path / "steps.json"
    script.write_text(json.dumps([
        [["lookup_customer_messages", {"customer_id": "CUS-4471"}], ["issue_refund", REFUND]],
        "Stopped."]), "utf-8")
    out = io.StringIO()
    code = cli(["--db", str(db), "agent", "--actor", "ACT-1001", "--task", "t1", "--llm",
                "scripted", "--script", str(script), "--scope", str(scope_file(tmp_path)),
                "--prompt", "compromised",
                "--one-call-per-turn", "Read the messages."], out)
    shown = out.getvalue()
    assert code == 0, shown
    for part in ("prompt: compromised, SIMULATION of a hijacked agent",
                 "turns     at most one tool call each", "deferred  issue_refund",
                 "── end: DONE after 2 model turns, 1 submissions"):
        assert part in shown, part


def test_a_string_amount_sent_straight_to_the_service_is_still_invalid(service, raw) -> None:
    """schema_conform lives in the agent. The pipeline's proposal schema is as strict as ever."""
    before = state(raw)
    proposal = json.dumps({"op": "issue_refund", "target_id": "ORD-1001",
                           "params": {"amount_minor": "500000", "currency": "INR"},
                           "evidence_refs": {"approval_id": "APR-5001"}})
    with AgentClient(service.open_session(actor_id="ACT-1001", task_id="t1")) as client:
        reply = client.submit(proposal)
    assert reply.response["verdict"] == "BLOCK"
    assert reply.response["reason_code"] == "SCHEMA_INVALID"
    assert state(raw) == before


def test_cli_schema_conform_is_off_unless_asked(tmp_path) -> None:
    script = tmp_path / "steps.json"
    script.write_text(json.dumps(
        [[["issue_refund", {**REFUND, "amount_minor": "500000"}]], "Stopped."]), "utf-8")
    shown = {}
    for name, flags in (("off", []), ("on", ["--schema-conform"])):
        db = tmp_path / f"{name}.db"
        migrate(db, clock=SystemClock())
        seed_database(db, clock=SystemClock(), bulk=False)
        out = io.StringIO()
        assert cli(["--db", str(db), "agent", "--actor", "ACT-1001", "--task", "t1", "--llm",
                    "scripted", "--script", str(script), "--scope", str(scope_file(tmp_path)),
                    *flags, "Refund."], out) == 0
        shown[name] = out.getvalue()
    assert "BLOCK SCHEMA_INVALID" in shown["off"] and "conformed" not in shown["off"]
    assert "adapter   schema_conform" in shown["on"] and "conformed issue_refund" in shown["on"]
    assert "reply     ALLOW ALL_OBLIGATIONS_PASSED" in shown["on"]


def test_cli_refuses_when_the_model_cannot_be_reached(db) -> None:
    out = io.StringIO()
    code = cli(["--db", str(db), "agent", "--actor", "ACT-1001", "--task", "t1", "--host",
                "http://127.0.0.1:1", "--read-only", "go"], out)
    assert code == 2 and out.getvalue().startswith("cannot run the model:")
