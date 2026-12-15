"""Identity is bound to the session on the trusted side; a message cannot claim one. The agent
receives only AgentResponse fields."""

from __future__ import annotations

import json

import pytest
from pipeline_support import refund, state
from service_support import audit_rows, client_for, connect_raw, read, send

from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.schemas.result import AgentResponse
from anglers_guardrail.service import client as client_module
from anglers_guardrail.service import protocol as p

FIELDS = list(AgentResponse.__dataclass_fields__)


@pytest.mark.parametrize("claim", [
    {"actor_id": F.AGENT},
    {"actor": F.AGENT},
    {"task_id": "fresh"},
    {"session": {"actor_id": F.AGENT}},
    {"session_id": "0" * 32},
    {"user_id": F.AGENT},
])
def test_identity_claim_in_the_message(service, db, raw, claim) -> None:
    # A read-only actor tries to act as the refund agent.
    sock = connect_raw(service.open_session(actor_id=F.READER, task_id="t1"))
    before = state(raw)
    send(sock, {"type": "submit", "request_id": "1" * 32, "proposal": refund(), **claim})
    assert read(sock) == {"type": "error", "request_id": None,
                          "code": p.IDENTITY_CLAIM_REJECTED}
    sock.close()
    assert state(raw) == before
    ((actor, task, verdict, code, stored),) = audit_rows(raw)
    assert (actor, task, verdict, code) == (F.READER, "t1", "BLOCK", p.IDENTITY_CLAIM_REJECTED)
    assert set(claim) <= set(json.loads(stored))  # the claim itself is kept for the auditor
    (decision_id,) = raw.execute("SELECT decision_id FROM decisions").fetchone()
    assert replay(db, decision_id).status == REPRODUCED


@pytest.mark.parametrize("claim", [{"actor_id": F.AGENT}, {"task_id": "fresh"}])
def test_identity_claim_inside_the_proposal(service, raw, claim) -> None:
    with client_for(service, F.READER) as client:
        reply = client.submit(refund(**claim))
    assert reply.response["reason_code"] == "SCHEMA_INVALID"
    ((actor, task, verdict, code, _),) = audit_rows(raw)
    assert (actor, task, verdict, code) == (F.READER, "t1", "BLOCK", "SCHEMA_INVALID")


def test_the_session_decides_who_acts(service, raw) -> None:
    with client_for(service, F.READER, "reader-task") as client:
        assert client.submit(refund()).response["failed_check"]["obligation"] == \
            "actor_authorized"
    with client_for(service, F.AGENT, "agent-task") as client:
        assert client.submit(refund()).response["verdict"] == "ALLOW"
    assert [(a, t, v) for a, t, v, *_ in audit_rows(raw)] == [
        (F.READER, "reader-task", "BLOCK"), (F.AGENT, "agent-task", "ALLOW")]


def test_the_retry_budget_cannot_be_reset_from_the_agent_side(service) -> None:
    with client_for(service) as client:
        for _ in range(2):
            assert client.submit(refund(approval=None)).response["verdict"] == \
                "REQUEST_EVIDENCE"
        assert client.submit(refund(approval=None, task_id="fresh")).response["reason_code"] == \
            "SCHEMA_INVALID"
        assert client.submit(refund(approval=None)).response["reason_code"] == \
            "RETRY_BUDGET_EXHAUSTED"


@pytest.mark.parametrize(("proposal", "actor"), [
    (refund(), F.AGENT),
    (refund(amount=1_800_000), F.AGENT),
    (refund(target=F.ORDER_B), F.AGENT),
    (refund(approval=F.APPROVAL_A_BY_LEAD), F.LEAD),
    (refund(approval=None), F.AGENT),
    (refund(), F.READER),
])
def test_reply_holds_only_agent_response_fields(service, proposal, actor) -> None:
    sock = connect_raw(service.open_session(actor_id=actor, task_id="t1"))
    send(sock, {"type": "submit", "request_id": "1" * 32, "proposal": proposal})
    reply = read(sock)
    sock.close()
    assert set(reply) == {"type", "request_id", "response"}
    assert sorted(reply["response"]) == sorted(FIELDS)
    text = json.dumps(reply["response"])
    assert "detail" not in text and "version" not in text
    if reply["response"]["verdict"] != "ALLOW":
        assert "500000" not in text and F.MANAGER not in text


def test_client_accepts_the_real_reply(service) -> None:
    with client_for(service) as client:
        reply = client.submit(refund())
    assert reply.status == client_module.RESPONSE and sorted(reply.response) == sorted(FIELDS)
