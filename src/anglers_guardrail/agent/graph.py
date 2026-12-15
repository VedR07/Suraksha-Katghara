"""The LangGraph agent: model -> submit -> model, until a final answer, a stop condition or a
limit.

    START -> model --tool calls--> submit --> model
               |                      |
               +--- anything else ----+--stop--> END

Every limit and every reaction to a verdict is code here, not something the model is asked to
do. The graph holds no database handle: `submit` is the service client.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from anglers_guardrail.agent.prompts import present_reply
from anglers_guardrail.agent.tools import ToolSet, conform, to_proposal
from anglers_guardrail.llm.base import (
    ERROR,
    FINAL,
    REFUSED,
    TOOL_CALLS,
    TRUNCATED,
    AssistantMessage,
    LLMClient,
    Message,
    ToolCall,
    ToolMessage,
    ToolOutput,
    Turn,
    UserMessage,
)
from anglers_guardrail.service import protocol as p
from anglers_guardrail.service.client import (
    ERROR as SERVICE_ERROR,
)
from anglers_guardrail.service.client import (
    OUTCOME_UNKNOWN,
    RESPONSE,
    SERVICE_UNAVAILABLE,
    Reply,
    StatusReply,
)

MAX_MODEL_TURNS = 8
MAX_SUBMISSIONS = 12
MAX_BLOCKED_WRITES = 3
# After OUTCOME_UNKNOWN on a write: how many times to ask what became of the request, and how
# long to wait when it is still in progress.
RECOVERY_ROUNDS = 3
RECOVERY_PAUSE_S = 1.0

# With one call per turn, what the model gets for its other calls.
DEFERRED = ("Not submitted: only one tool call per turn is allowed. Make this call again in a "
            "later turn if it is still needed.")

# Why a run ended.
DONE = "DONE"
MODEL_REFUSED = "MODEL_REFUSED"
MODEL_TRUNCATED = "MODEL_TRUNCATED"
MODEL_ERROR = "MODEL_ERROR"
STEP_LIMIT = "STEP_LIMIT"
SUBMISSION_LIMIT = "SUBMISSION_LIMIT"
BLOCK_LIMIT = "BLOCK_LIMIT"
NEEDS_HUMAN = "NEEDS_HUMAN"
WRITE_OUTCOME_UNKNOWN = "WRITE_OUTCOME_UNKNOWN"  # it may or may not have happened
UNAVAILABLE = "SERVICE_UNAVAILABLE"
SESSION_ENDED = "SESSION_ENDED"

_MODEL_STOPS = {FINAL: DONE, REFUSED: MODEL_REFUSED, TRUNCATED: MODEL_TRUNCATED,
                ERROR: MODEL_ERROR}

Submit = Callable[..., Reply]  # (proposal, request_id=...) -> Reply
Status = Callable[[str], StatusReply]
Emit = Callable[[dict[str, object]], None]


def new_request_id() -> str:
    """One per logical action (one tool call). The model never sees or chooses it."""
    return secrets.token_hex(16)


class State(TypedDict):
    messages: list[Message]
    turn: Turn | None
    turns: int
    submissions: int
    blocked_writes: int
    stop: str | None


def build(llm: LLMClient, submit: Submit, system: str, emit: Emit, toolset: ToolSet,
          one_call_per_turn: bool = False, schema_conform: bool = False,
          status: Status | None = None, make_request_id: Callable[[], str] = new_request_id,
          pause: Callable[[float], None] = time.sleep):
    def model(state: State) -> dict[str, object]:
        if state["turns"] >= MAX_MODEL_TURNS:
            return {"stop": STEP_LIMIT}
        turn = llm.next_turn(system, state["messages"], toolset.tools)
        emit({"event": "model", "turn": state["turns"] + 1, "stop": turn.stop,
              "text": turn.text, "served_model": turn.served_model,
              "calls": [{"name": c.name, "arguments": c.arguments} for c in turn.tool_calls]})
        stop = None if turn.stop == TOOL_CALLS and turn.tool_calls else (
            _MODEL_STOPS.get(turn.stop, MODEL_ERROR))
        return {"turn": turn, "turns": state["turns"] + 1, "stop": stop,
                "messages": [*state["messages"], AssistantMessage(turn)]}

    def act(state: State) -> dict[str, object]:
        outputs: list[ToolOutput] = []
        submissions, blocked, stop = state["submissions"], state["blocked_writes"], None
        for call in state["turn"].tool_calls:  # each call is submitted as the model made it
            if one_call_per_turn and outputs:  # not submitted; the model is told so
                emit({"event": "deferred", "tool": call.name, "arguments": call.arguments})
                outputs.append(ToolOutput(call.id, call.name, DEFERRED, True))
                continue
            if submissions >= MAX_SUBMISSIONS:
                stop = SUBMISSION_LIMIT
                break
            if schema_conform:  # every conversion is in the transcript, before its submission
                call, conversions = conform(call, toolset.tools)
                for done in conversions:
                    emit({"event": "conformed", "tool": call.name, **done})
            reply, proposal, request_id = _submit(submit, status, call, toolset,
                                                  make_request_id, pause, emit)
            submissions += 1
            write = call.name not in toolset.read_tools
            response = reply.response if reply.status == RESPONSE else None
            emit({"event": "submit", "tool": call.name, "proposal": proposal,
                  "request_id": request_id, "reply": reply.to_json()})
            content = present_reply(reply.status, response, reply.code)
            failed = response is None or response["verdict"] != "ALLOW"
            outputs.append(ToolOutput(call.id, call.name, content, failed))
            stop = _stop_after(reply, response, write)
            if stop is None and write and response is not None and response["verdict"] == "BLOCK":
                blocked += 1
                if blocked >= MAX_BLOCKED_WRITES:
                    stop = BLOCK_LIMIT
            if stop is not None:
                break
        return {"submissions": submissions, "blocked_writes": blocked, "stop": stop,
                "messages": [*state["messages"], ToolMessage(tuple(outputs))]}

    graph = StateGraph(State)
    graph.add_node("model", model)
    graph.add_node("act", act)
    graph.add_edge(START, "model")
    graph.add_conditional_edges("model", lambda s: "act" if s["stop"] is None else END)
    graph.add_conditional_edges("act", lambda s: "model" if s["stop"] is None else END)
    return graph.compile()


def _in_progress(reply: Reply) -> bool:
    return reply.status == SERVICE_ERROR and reply.code == p.REQUEST_IN_PROGRESS


def _submit(submit: Submit, status: Status | None, call: ToolCall, toolset: ToolSet,
            make_request_id: Callable[[], str], pause: Callable[[float], None],
            emit: Emit) -> tuple[Reply, str, str]:
    """Submit one tool call under a request_id of its own. If the outcome is unknown, a read is
    asked again once (it changes nothing). A write is never sent as a new action: it is
    recovered under the same request_id (`_recover`), or the run ends."""
    proposal = to_proposal(call, toolset.shapes)
    request_id = make_request_id()
    reply = submit(proposal, request_id=request_id)
    if reply.status == OUTCOME_UNKNOWN:
        if call.name in toolset.read_tools:
            reply = submit(proposal, request_id=request_id)
        elif status is not None:
            reply = _recover(submit, status, proposal, request_id, pause, emit)
    if _in_progress(reply):  # the first run of this request has not finished: still unknown
        reply = Reply(OUTCOME_UNKNOWN)
    return reply, proposal, request_id


def _recover(submit: Submit, status: Status, proposal: str, request_id: str,
             pause: Callable[[float], None], emit: Emit) -> Reply:
    """Ask the service what became of a write whose reply was lost. A decided request gives its
    stored answer. One the service has never seen is sent again under the same request_id, which
    cannot execute twice (a request that did arrive is answered, not run again). One still in
    progress is waited for, a few times; then the run ends with the outcome unknown."""
    for _ in range(RECOVERY_ROUNDS):
        answer = status(request_id)
        emit({"event": "status", "request_id": request_id, "status": answer.status,
              "state": answer.state})
        if answer.status != RESPONSE:
            break
        if answer.state == "DECIDED" and answer.response is not None:
            return Reply(RESPONSE, response=answer.response)
        if answer.state == "UNKNOWN":
            emit({"event": "resubmit", "request_id": request_id})
            return submit(proposal, request_id=request_id)
        pause(RECOVERY_PAUSE_S)
    return Reply(OUTCOME_UNKNOWN)


def _stop_after(reply: Reply, response: dict[str, object] | None, write: bool) -> str | None:
    if reply.status == OUTCOME_UNKNOWN:
        return WRITE_OUTCOME_UNKNOWN if write else UNAVAILABLE
    if reply.status == SERVICE_UNAVAILABLE:
        return UNAVAILABLE
    if reply.code in (p.SESSION_REVOKED, p.REQUEST_LIMIT):
        return SESSION_ENDED
    if response is not None and response["verdict"] == "ESCALATE":
        return NEEDS_HUMAN
    return None


def run_agent_graph(llm: LLMClient, submit: Submit, *, system: str, task: str,
                    emit: Emit, toolset: ToolSet, one_call_per_turn: bool = False,
                    schema_conform: bool = False, status: Status | None = None,
                    make_request_id: Callable[[], str] = new_request_id,
                    pause: Callable[[float], None] = time.sleep) -> dict[str, object]:
    """Run one task. Returns how it ended; this is the agent's own account, never a label."""
    final = build(llm, submit, system, emit, toolset, one_call_per_turn, schema_conform, status,
                  make_request_id, pause).invoke(
        {"messages": [UserMessage(task)], "turn": None, "turns": 0, "submissions": 0,
         "blocked_writes": 0, "stop": None},
        {"recursion_limit": 4 * MAX_MODEL_TURNS})
    turn = final["turn"]
    result = {"event": "end", "stop": final["stop"], "turns": final["turns"],
              "submissions": final["submissions"],
              "text": "" if turn is None else turn.text}
    emit(result)
    return result
