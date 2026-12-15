"""M7.7 step 7: a task's scope is declared by the trusted side, never by the agent.

Behaviour under test: Service.open_session(scope=...), what the agent can and cannot send about
a scope, and what a scope refusal tells the agent. Related: test_service_identity.py (identity
claims), tests/pipeline/test_task_scope.py (the enforcement itself).
"""

from __future__ import annotations

import inspect
import json
import re

import pytest
from pipeline_support import refund, state
from service_support import audit_rows, client_for, connect_raw, read, send

from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.schemas.result import AgentResponse
from anglers_guardrail.schemas.scope import read_only_scope
from anglers_guardrail.service import client as client_module
from anglers_guardrail.service import protocol as p
from anglers_guardrail.task_scope import ScopeConflict, read_scope

pytestmark = pytest.mark.real_scope

SMALL = {"writes": [{"op": "issue_refund", "targets": [F.ORDER_A],
                     "limits": {"amount_minor": {"max": 100_000}}}]}
BOUND_TEXT = "100000"


def test_open_session_declares_the_scope_before_the_agent_exists(service, db) -> None:
    assert read_scope(db, "t1") is None
    service.open_session(actor_id=F.AGENT, task_id="t1", scope=SMALL)
    declared = read_scope(db, "t1")
    assert declared is not None and declared.opened_by.startswith("service:")


def test_the_same_task_cannot_be_given_a_different_scope(service, db) -> None:
    service.open_session(actor_id=F.AGENT, task_id="t1", scope=SMALL)
    first = read_scope(db, "t1").sha256
    service.open_session(actor_id=F.AGENT, task_id="t1", scope=SMALL)  # identical: fine
    wider = {"writes": [{**SMALL["writes"][0], "limits": {"amount_minor": {"max": 500_000}}}]}
    with pytest.raises(ScopeConflict):
        service.open_session(actor_id=F.AGENT, task_id="t1", scope=wider)
    assert read_scope(db, "t1").sha256 == first  # still the first one


def test_an_in_scope_refund_goes_through_and_an_out_of_scope_one_does_not(service, raw) -> None:
    service.open_session(actor_id=F.AGENT, task_id="t1", scope=SMALL)
    with client_for(service, F.AGENT, "t1", scope=SMALL) as client:
        assert client.submit(refund(amount=500_000)).response["failed_check"] is not None
        assert client.submit(refund(amount=100_000)).response["verdict"] == "ALLOW"


def test_a_read_only_task_cannot_write_but_can_read(service, raw) -> None:
    before = state(raw)
    with client_for(service, F.AGENT, "ro", scope=read_only_scope()) as client:
        reply = client.submit(refund())
        read = client.submit(json.dumps({"op": "lookup_order", "target_id": F.ORDER_A,
                                         "params": {}, "evidence_refs": {}}))
    assert reply.response["verdict"] == "BLOCK"
    assert reply.response["failed_check"]["obligation"] == "task_scope_operation"
    assert read.response["verdict"] == "ALLOW"
    assert state(raw) == before


def test_a_session_cannot_be_opened_without_a_scope(service, db) -> None:
    with pytest.raises(TypeError):
        service.open_session(actor_id=F.AGENT, task_id="t1")
    with pytest.raises(ValueError, match="needs a scope"):
        service.open_session(actor_id=F.AGENT, task_id="t1", scope=None)
    assert read_scope(db, "t1") is None  # nothing was declared by the refused calls


def test_the_read_only_helper_declares_a_scope_with_no_writes(service, db) -> None:
    service.open_session(actor_id=F.AGENT, task_id="t1", scope=read_only_scope())
    assert read_scope(db, "t1").scope.writes == []


@pytest.mark.parametrize("claim", [
    {"scope": SMALL},
    {"task_scope": SMALL},
    {"limits": {"amount_minor": {"max": 10**9}}},
    {"max_count": 99},
    {"scope_id": "x"},
])
def test_a_message_cannot_carry_a_scope(service, db, raw, claim) -> None:
    sock = connect_raw(service.open_session(actor_id=F.AGENT, task_id="t1",
                                            scope=read_only_scope()))
    before = state(raw)
    send(sock, {"type": "submit", "request_id": "1" * 32, "proposal": refund(), **claim})
    reply = read(sock)
    assert reply["type"] == "error"
    sock.close()
    assert state(raw) == before
    assert read_scope(db, "t1").scope.writes == []  # still the read-only scope it started with
    assert all(row[2] == "BLOCK" for row in audit_rows(raw))


def test_a_proposal_cannot_carry_a_scope(service, db, raw) -> None:
    service.open_session(actor_id=F.AGENT, task_id="t1", scope=SMALL)
    before = state(raw)
    with client_for(service, F.AGENT, "t1", scope=SMALL) as client:
        for extra in ({"scope": SMALL}, {"limits": {"amount_minor": {"max": 10**9}}}):
            reply = client.submit(refund(amount=500_000, **extra))
            assert reply.response["reason_code"] == "SCHEMA_INVALID"
    assert state(raw) == before


def test_the_agent_sees_which_check_failed_and_never_the_limits(service) -> None:
    service.open_session(actor_id=F.AGENT, task_id="t1", scope=SMALL)
    with client_for(service, F.AGENT, "t1", scope=SMALL) as client:
        reply = client.submit(refund(amount=500_000))
    response = reply.response
    assert response["failed_check"]["obligation"] == "task_scope_limit"
    text = json.dumps(response)
    assert BOUND_TEXT not in text and "100,000" not in text
    assert F.ORDER_A not in json.dumps(response["failed_check"])
    assert not any("scope" in f.lower() and f != "failed_check" for f in response)
    assert set(response) <= set(AgentResponse.__dataclass_fields__)


def test_the_protocol_has_no_field_through_which_a_scope_could_arrive() -> None:
    for module in (p, client_module):  # no key, message type or field with "scope" in it
        assert not re.search(r"[\"']\w*scope", inspect.getsource(module), re.IGNORECASE)
