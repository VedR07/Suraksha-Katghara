"""M7.5 over the real socket service: a retry under the same request_id after a lost reply.

The scope of a request is (actor_id, task_id, request_id), not the session, so a retry survives a
service restart and a new session. The service process here really dies (os._exit) at one stage.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from pipeline_support import refund, state
from service_support import client_for, connect_raw, read, send

from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.service import client as client_module
from anglers_guardrail.service import protocol as p
from anglers_guardrail.service.client import AgentClient, Credentials
from anglers_guardrail.service.server import Service

WORKER = Path(__file__).with_name("service_worker.py")
RID = "c" * 32
TASK = "crash"  # the task the worker's session is opened for


def submit_to_dying_service(db, stage: str, request_id: str = RID) -> client_module.Reply:
    proc = subprocess.Popen([sys.executable, str(WORKER), str(db), stage],  # noqa: S603
                            stdout=subprocess.PIPE, text=True)
    try:
        credentials = Credentials.from_json(json.loads(proc.stdout.readline()))
        with AgentClient(credentials, reply_timeout=60) as client:
            reply = client.submit(refund(), request_id=request_id)
        assert proc.wait(60) == 17
    finally:
        proc.kill()
        proc.communicate()
    return reply


def restarted(db, clock) -> Service:
    return Service(Pipeline(db, clock=clock, busy_timeout_s=5.0, audit_backoff_s=0.01))


def counts(raw) -> dict[str, int]:
    return {t: raw.execute(f"SELECT count(*) FROM {t}").fetchone()[0]  # noqa: S608
            for t in ("refunds", "executions", "pipeline_runs", "decisions", "request_events")}


def test_kill_after_commit_then_retry_returns_the_original_allow_and_executes_once(
        db, raw, clock) -> None:
    lost = submit_to_dying_service(db, "before_reply")
    assert lost.status == client_module.OUTCOME_UNKNOWN and lost.response is None
    original = raw.execute(
        "SELECT r.decision_id, d.final_verdict, d.reason_code, r.request_id FROM pipeline_runs r "
        "JOIN decisions d USING (decision_id)").fetchone()
    refund_id = raw.execute("SELECT id FROM refunds").fetchone()[0]
    before = counts(raw)
    print(f"\n  service killed after commit, before reply: agent saw {lost.status}")
    print(f"  committed: decision {original[0]} {original[1]} {original[2]}, refund {refund_id},"
          f" counts {before}")

    # a new service, so a new session
    with restarted(db, clock) as service, AgentClient(
            service.open_session(actor_id=F.AGENT, task_id=TASK)) as client:
        status = client.status(RID)
        retry = client.submit(refund(), request_id=RID)
    print(f"  after restart (new session, same actor+task): status {status.state},"
          f" retry {retry.status} {retry.response['verdict']} {retry.response['reason_code']}"
          f" decision {retry.response['decision_id']}")
    after = counts(raw)
    print(f"  counts after the retry: {after}")
    assert status.state == "DECIDED" and status.response["decision_id"] == original[0]
    assert retry.status == client_module.RESPONSE
    assert retry.response["verdict"] == "ALLOW" == original[1]
    assert retry.response["decision_id"] == original[0]
    assert retry.response["result"]["refund_id"] == refund_id
    assert after["refunds"] == after["executions"] == 1 and after["pipeline_runs"] == 1
    assert after["request_events"] == 2  # the status query and the duplicate returned
    events = raw.execute("SELECT kind, result, original_decision_id FROM request_events"
                         " ORDER BY rowid").fetchall()
    assert events == [("STATUS_QUERY", "DECIDED", original[0]),
                      ("DUPLICATE_RETURNED", "ALL_OBLIGATIONS_PASSED", original[0])]


@pytest.mark.parametrize("stage", ["after_run_row", "after_begin", "after_business_write",
                                   "before_commit"])
def test_kill_before_commit_then_a_late_retry_is_sealed_and_nothing_executes(
        db, raw, clock, stage) -> None:
    lost = submit_to_dying_service(db, stage)
    assert lost.status == client_module.OUTCOME_UNKNOWN
    before = state(raw)
    clock.advance(61)
    with restarted(db, clock) as service, AgentClient(
            service.open_session(actor_id=F.AGENT, task_id=TASK)) as client:
        assert client.status(RID).state == "IN_PROGRESS"
        retry = client.submit(refund(), request_id=RID)
        assert retry.response["verdict"] == "BLOCK"
        assert retry.response["reason_code"] == "REQUEST_ABANDONED"
        assert state(raw) == before  # the sealed original can never run
        # to try again the agent must use a new request_id: that one executes
        fresh = client.submit(refund(), request_id="d" * 32)
        assert fresh.response["verdict"] == "ALLOW"
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1


def test_an_early_retry_is_told_the_request_is_in_progress(db, raw, clock) -> None:
    submit_to_dying_service(db, "before_commit")
    before = state(raw)
    with restarted(db, clock) as service, AgentClient(
            service.open_session(actor_id=F.AGENT, task_id=TASK)) as client:
        retry = client.submit(refund(), request_id=RID)
    assert retry.status == client_module.ERROR and retry.code == p.REQUEST_IN_PROGRESS
    assert retry.response is None and state(raw) == before
    assert raw.execute("SELECT count(*) FROM decisions").fetchone()[0] == 0


def test_a_retry_in_another_task_is_a_new_request(db, raw, clock) -> None:
    submit_to_dying_service(db, "before_reply")
    original = raw.execute("SELECT decision_id FROM decisions").fetchone()[0]
    with restarted(db, clock) as service, client_for(service, F.AGENT, "other-task") as client:
        assert client.status(RID).state == "UNKNOWN"  # nothing is revealed across tasks
        retry = client.submit(refund(), request_id=RID)
    assert retry.response["decision_id"] != original


# ── without a crash ─────────────────────────────────────────────────────────────────────────


def test_a_repeat_on_a_live_service_is_answered_without_running_again(service, raw) -> None:
    with client_for(service) as client:
        first = client.submit(refund(), request_id=RID)
        before = state(raw)
        again = client.submit(refund(), request_id=RID)
    assert again.response == first.response and state(raw) == before
    assert raw.execute("SELECT count(*) FROM pipeline_runs").fetchone()[0] == 1


def test_another_proposal_under_the_same_id_is_blocked_as_a_conflict(service, raw) -> None:
    with client_for(service) as client:
        first = client.submit(refund(amount=100_000), request_id=RID)
        other = client.submit(refund(amount=200_000), request_id=RID)
    assert first.response["verdict"] == "ALLOW"
    assert (other.response["verdict"], other.response["reason_code"]) == (
        "BLOCK", "IDEMPOTENCY_CONFLICT")
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1


def test_concurrent_repeats_over_the_socket_execute_once(service, raw) -> None:
    out: list = []
    barrier = threading.Barrier(6)

    def worker() -> None:
        with client_for(service) as client:
            barrier.wait()
            out.append(client.submit(refund(), request_id=RID))

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    answered = [r for r in out if r.status == client_module.RESPONSE]
    assert len(out) == 6 and {r.response["decision_id"] for r in answered} <= {
        answered[0].response["decision_id"]}
    assert {r.code for r in out if r.status != client_module.RESPONSE} <= {p.REQUEST_IN_PROGRESS}
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1


# ── the wire ────────────────────────────────────────────────────────────────────────────────


def test_status_names_only_the_request_and_returns_only_agent_fields(service) -> None:
    sock = connect_raw(service.open_session(actor_id=F.AGENT, task_id="t1"))
    send(sock, {"type": "submit", "request_id": RID, "proposal": refund()})
    read(sock)
    send(sock, {"type": "status", "request_id": RID})
    reply = read(sock)
    assert set(reply) == {"type", "request_id", "state", "response"}
    assert reply["state"] == "DECIDED" and reply["request_id"] == RID
    send(sock, {"type": "status", "request_id": "1" * 32})
    assert read(sock)["state"] == "UNKNOWN"
    sock.close()


@pytest.mark.parametrize("message", [
    {"type": "status", "request_id": "r1"},
    {"type": "status"},
    {"type": "status", "request_id": RID, "actor_id": F.LEAD},
    {"type": "status", "request_id": RID, "task_id": "elsewhere"},
    {"type": "submit", "request_id": "short", "proposal": "{}"},
    {"type": "submit", "proposal": "{}"},
])
def test_a_status_or_submit_without_a_valid_request_id_or_with_a_claim_is_refused(
        service, raw, message) -> None:
    sock = connect_raw(service.open_session(actor_id=F.AGENT, task_id="t1"))
    send(sock, message)
    reply = read(sock)
    assert reply["type"] == "error" and reply["code"] in (
        p.PROTOCOL_VIOLATION, p.IDENTITY_CLAIM_REJECTED, p.BAD_MESSAGE)
    sock.close()
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 0
