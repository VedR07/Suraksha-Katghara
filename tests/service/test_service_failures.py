"""Service killed at every stage, lost and slow replies, agent death, internal errors."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest
from pipeline_support import decision, refund, state
from service_support import audit_rows, client_for, connect_raw, send, wait_until

from anglers_guardrail.audit.integrity import incomplete_runs
from anglers_guardrail.db.connections import integrity_read_conn
from anglers_guardrail.service import client as client_module
from anglers_guardrail.service import server
from anglers_guardrail.service.client import AgentClient, Credentials
from anglers_guardrail.service.launcher import run_agent
from anglers_guardrail.service.server import Service
from conftest import NOW
from scope_support import read_only_scope

WORKER = Path(__file__).with_name("service_worker.py")

BEFORE_COMMIT = ["after_run_row", "before_begin", "after_begin", "after_reread", "after_rerun",
                 "after_consume", "after_business_write", "after_decision_insert",
                 "after_execution_insert", "before_commit"]


def submit_to_dying_service(db, stage: str) -> client_module.Reply:
    proc = subprocess.Popen([sys.executable, str(WORKER), str(db), stage],  # noqa: S603
                            stdout=subprocess.PIPE, text=True)
    try:
        credentials = Credentials.from_json(json.loads(proc.stdout.readline()))
        with AgentClient(credentials, reply_timeout=60) as client:
            reply = client.submit(refund())
        assert proc.wait(60) == 17
    finally:
        proc.kill()
        proc.communicate()
    return reply


def the_run(raw) -> str:
    ((decision_id,),) = raw.execute("SELECT decision_id FROM pipeline_runs").fetchall()
    return decision_id


@pytest.mark.parametrize("stage", BEFORE_COMMIT)
def test_service_killed_before_commit(db, raw, clock, stage) -> None:
    before = state(raw)
    reply = submit_to_dying_service(db, stage)
    assert reply.status == client_module.OUTCOME_UNKNOWN and reply.response is None
    assert state(raw) == before
    decision_id = the_run(raw)
    assert decision(raw, decision_id) is None
    conn = integrity_read_conn(db)
    try:
        assert incomplete_runs(conn, now=NOW + timedelta(seconds=60),
                               min_age=timedelta(seconds=60)) == [decision_id]
    finally:
        conn.close()
    from anglers_guardrail.pipeline import Pipeline

    with Service(Pipeline(db, clock=clock)) as restarted, client_for(restarted) as client:
        assert client.submit(refund()).response["verdict"] == "ALLOW"


def test_service_killed_after_commit_before_reply(db, raw) -> None:
    reply = submit_to_dying_service(db, "before_reply")
    assert reply.status == client_module.OUTCOME_UNKNOWN  # never reported as BLOCK
    row = decision(raw, the_run(raw))
    assert row["final_verdict"] == "ALLOW"  # it did happen
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1


def test_slow_reply_is_outcome_unknown(service, raw, monkeypatch) -> None:
    monkeypatch.setattr(server, "_before_reply", lambda: time.sleep(1.0))
    with client_for(service, reply_timeout=0.3) as client:
        reply = client.submit(refund())
    assert reply.status == client_module.OUTCOME_UNKNOWN
    wait_until(lambda: service._inflight == 0)
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1


def test_agent_dies_mid_request(service, raw) -> None:
    sock = connect_raw(service.open_session(actor_id="ACT-1001", task_id="t1"))
    send(sock, {"type": "submit", "request_id": "1" * 32, "proposal": refund()})
    sock.close()
    wait_until(lambda: [r[2] for r in audit_rows(raw)] == ["ALLOW"])
    with client_for(service) as client:  # the service is fine
        assert client.submit(refund()).response["verdict"] == "BLOCK"


def test_hung_agent_is_killed_and_its_session_revoked(service) -> None:
    run = run_agent(service, actor_id="ACT-1001", task_id="t1", proposals=[],
                    scope=read_only_scope(),
                    command=(sys.executable, "-I", "-c", "import time; time.sleep(60)"),
                    timeout=1.0)
    assert run.returncode is None
    assert all(s.revoked for s in service._sessions.values())


def test_internal_error_is_outcome_unknown_and_reveals_nothing(service, db, monkeypatch) -> None:
    def boom(*args, **kwargs):
        raise RuntimeError(f"secret path {db}")

    monkeypatch.setattr(service.pipeline, "submit", boom)
    sock = connect_raw(service.open_session(actor_id="ACT-1001", task_id="t1"))
    send(sock, {"type": "submit", "request_id": "1" * 32, "proposal": refund()})
    from service_support import read

    assert read(sock) == {"type": "error", "request_id": "1" * 32, "code": "INTERNAL_ERROR"}
    sock.close()
    with client_for(service) as client:
        assert client.submit(refund()).status == client_module.OUTCOME_UNKNOWN


def test_before_reply_seam_is_test_only() -> None:
    import inspect

    src = Path(server.__file__).parent.parent
    offenders = [p.name for p in src.rglob("*.py") if p != Path(server.__file__)
                 and "_before_reply" in p.read_text("utf-8")]
    assert offenders == []
    assert list(inspect.signature(server._before_reply).parameters) == []
    assert list(inspect.signature(Service.__init__).parameters) == ["self", "pipeline", "limits"]
