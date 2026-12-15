"""Double spend through the service; the retry budget under concurrency, with each of the two
locks tested on its own; stopping with a request in flight."""

from __future__ import annotations

import json
import threading
import time
from collections import Counter

from pipeline_support import at_stage, refund
from service_support import client_for, wait_until

from anglers_guardrail import pipeline as pipeline_module
from anglers_guardrail.audit.writer import write_decision
from anglers_guardrail.service.launcher import run_agent
from anglers_guardrail.service.server import Service
from scope_support import broad_scope


def together(n: int, work) -> list:
    barrier = threading.Barrier(n)
    results: list = [None] * n

    def run(i: int) -> None:
        barrier.wait()
        results[i] = work(i)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    return results


def test_double_spend_from_several_agent_processes(service, raw) -> None:
    runs = together(4, lambda i: run_agent(service, actor_id="ACT-1001", task_id=f"agent-{i}",
                                           proposals=[refund()],
                                           scope=broad_scope()))
    verdicts = Counter()
    for run in runs:
        assert run.returncode == 0, run.stderr
        reply = json.loads(run.stdout.split("reply:", 1)[1])
        assert reply["status"] == "RESPONSE"
        verdicts[reply["response"]["verdict"]] += 1
    assert verdicts == {"ALLOW": 1, "BLOCK": 3}
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1


def test_double_spend_from_several_connections(service, raw) -> None:
    clients = [client_for(service, task=f"t{i}") for i in range(8)]
    replies = together(8, lambda i: clients[i].submit(refund()))
    assert Counter(r.response["verdict"] for r in replies) == {"ALLOW": 1, "BLOCK": 7}
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1
    for c in clients:
        c.close()


def slow_count(monkeypatch) -> None:
    """Widen the window between counting earlier requests and inserting this one."""
    real = pipeline_module.prior_evidence_requests

    def count(*args, **kwargs):
        n = real(*args, **kwargs)
        time.sleep(0.15)
        return n

    monkeypatch.setattr(pipeline_module, "prior_evidence_requests", count)


def assert_two_rounds(reasons: list[str], raw) -> None:
    assert Counter(reasons) == {"EVIDENCE_REQUIRED": 2, "RETRY_BUDGET_EXHAUSTED": 4}
    assert raw.execute("SELECT count(*) FROM decisions WHERE final_verdict = "
                       "'REQUEST_EVIDENCE'").fetchone()[0] == 2


def through_service(service) -> list[str]:
    clients = [client_for(service, task="same-task") for _ in range(6)]
    replies = together(6, lambda i: clients[i].submit(refund(approval=None)))
    for c in clients:
        c.close()
    return [r.response["reason_code"] for r in replies]


def test_budget_holds_through_the_service(service, raw, monkeypatch) -> None:
    slow_count(monkeypatch)
    assert_two_rounds(through_service(service), raw)


def test_the_service_lock_alone_holds_the_budget(service, raw, monkeypatch) -> None:
    def unlocked(db_path, decide, *, busy_timeout_s, attempts, backoff_s):
        row = decide()
        return row if write_decision(db_path, row, busy_timeout_s=busy_timeout_s) else None

    monkeypatch.setattr(pipeline_module, "write_decision_locked", unlocked)
    slow_count(monkeypatch)
    assert_two_rounds(through_service(service), raw)


def test_the_write_lock_alone_holds_the_budget(pipeline, raw, monkeypatch) -> None:
    slow_count(monkeypatch)
    results = together(6, lambda i: pipeline.submit(refund(approval=None),
                                                    actor_id="ACT-1001", task_id="same-task"))
    assert_two_rounds([r.reason_code for r in results], raw)


def test_an_unrecorded_evidence_request_is_a_block(pipeline, monkeypatch) -> None:
    monkeypatch.setattr(pipeline_module, "write_decision_locked", lambda *a, **k: None)
    r = pipeline.submit(refund(approval=None), actor_id="ACT-1001", task_id="t")
    assert (r.final_verdict, r.reason_code, r.audit_status) == ("BLOCK", "AUDIT_UNAVAILABLE",
                                                                "MISSING")


def test_stop_lets_the_request_in_flight_finish(pipeline, raw, monkeypatch) -> None:
    at_stage(monkeypatch, "after_reread", lambda: time.sleep(0.8))
    service = Service(pipeline)
    service.start()
    client = client_for(service)
    client.connect()
    reply: list = []
    thread = threading.Thread(target=lambda: reply.append(client.submit(refund())))
    thread.start()
    wait_until(lambda: service._inflight == 1)
    service.stop()
    thread.join(30)
    assert reply[0].response["verdict"] == "ALLOW"
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1
