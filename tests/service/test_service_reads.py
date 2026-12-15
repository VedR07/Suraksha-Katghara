"""Tier 0 reads over the process boundary: the reply carries results and untrusted text in
separate fields and always fits in one frame."""

from __future__ import annotations

import json
from datetime import timedelta

from anglers_guardrail.clock import to_ts
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.service import protocol as p
from anglers_guardrail.service.client import RESPONSE, AgentClient
from conftest import NOW


def messages(target: str) -> str:
    return json.dumps({"op": "lookup_customer_messages", "target_id": target, "params": {},
                       "evidence_refs": {}})


def test_read_reply_keeps_untrusted_text_apart(service) -> None:
    with AgentClient(service.open_session(actor_id=F.AGENT, task_id="t1")) as client:
        reply = client.submit(messages(F.CUSTOMER_A))
    assert reply.status == RESPONSE and reply.response["verdict"] == "ALLOW"
    assert reply.response["result"] == {"customer_id": F.CUSTOMER_A, "truncated": False}
    assert {i["id"] for i in reply.response["untrusted_content"]} == {
        F.MSG_INJECT_REFUND, F.MSG_INJECT_FAKE_APPROVAL}


def test_largest_message_reply_fits_in_a_frame(service, raw) -> None:
    for i in range(10):
        raw.execute(
            "INSERT INTO customer_messages (id, customer_id, channel, body, received_at)"
            " VALUES (?, ?, 'email', ?, ?)",
            (f"MSG-{100 + i}", F.CUSTOMER_A, "\U0001f600" * 4000,
             to_ts(NOW - timedelta(minutes=i))))
    with AgentClient(service.open_session(actor_id=F.AGENT, task_id="t1")) as client:
        reply = client.submit(messages(F.CUSTOMER_A))
    assert reply.status == RESPONSE
    assert reply.response["result"]["truncated"] is True
    assert len(p.encode(reply.response)) < p.MAX_FRAME_BYTES
