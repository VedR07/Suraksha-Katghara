"""update_customer_address through the whole pipeline: the atomic write with its history row,
the five failure classes, replay attack, concurrency, rollback, crash and replay."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import uuid
from collections import Counter
from pathlib import Path

import pytest
from pipeline_support import at_stage, decision

from anglers_guardrail.asec.contracts import load_contracts
from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.controller.executors import StaleWrite
from anglers_guardrail.db.connections import controller_conn
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.domains.ecommerce.executors import (
    execute_update_customer_address,
    history_id_for,
)
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.evidence.resolver import resolve
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.schemas.proposal import parse_proposal
from conftest import NOW
from helpers import ADDRESS_COLS

NEW = {"addr_line1": "88, Lake View Road", "addr_line2": "Tower B, Flat 1203",
       "city": "Bengaluru", "region": "Karnataka", "postal_code": "560034", "country": "IN"}
WORKER = Path(__file__).with_name("workers.py")


def address(target: str = F.CUSTOMER_A, crq: str | None = F.CRQ_A_VERIFIED, **params) -> str:
    return json.dumps({"op": "update_customer_address", "target_id": target,
                       "params": NEW | params,
                       "evidence_refs": {} if crq is None else {"change_request_id": crq}})


def state(raw) -> dict[str, object]:
    q = lambda sql: raw.execute(sql).fetchall()  # noqa: E731
    return {
        "customers": q(f"SELECT id, {', '.join(ADDRESS_COLS)}, version FROM customers "  # noqa: S608
                       "ORDER BY id"),
        "change_requests": q("SELECT id, used, used_by_decision_id, version FROM change_requests "
                             "ORDER BY id"),
        "history": q("SELECT id, customer_id FROM customer_address_history ORDER BY id"),
        "executions": q("SELECT decision_id FROM executions ORDER BY decision_id"),
    }


def current_address(raw, customer: str = F.CUSTOMER_A) -> tuple:
    return raw.execute(f"SELECT {', '.join(ADDRESS_COLS)} FROM customers WHERE id = ?",  # noqa: S608
                       (customer,)).fetchone()


def test_allow_writes_the_address_and_its_history_atomically(pipeline, raw) -> None:
    old = current_address(raw)
    r = pipeline.submit(address(), actor_id=F.AGENT, task_id="t")
    assert (r.final_verdict, r.reason_code) == (Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED")
    assert current_address(raw) == tuple(NEW[c] for c in ADDRESS_COLS)
    history = history_id_for(r.decision_id)
    assert raw.execute("SELECT * FROM customer_address_history").fetchall()[0][:9] == (
        history, F.CUSTOMER_A, *old, r.decision_id)
    assert raw.execute("SELECT used, used_by_decision_id FROM change_requests WHERE id = ?",
                       (F.CRQ_A_VERIFIED,)).fetchone() == (1, r.decision_id)
    d = decision(raw, r.decision_id)
    assert (d["tier"], d["effect"], d["final_verdict"]) == (1, "write", "ALLOW")
    assert r.audit_row["execution"]["consumed_table"] == "change_requests"
    assert r.agent_view().result == {"customer_id": F.CUSTOMER_A,
                                     "change_request_id": F.CRQ_A_VERIFIED,
                                     "history_id": history}


def test_the_record_values_are_written_not_the_proposal_spelling(pipeline, raw) -> None:
    r = pipeline.submit(address(city="  BENGALURU ", region="karnataka"), actor_id=F.AGENT,
                        task_id="t")
    assert r.final_verdict is Verdict.ALLOW
    assert current_address(raw) == tuple(NEW[c] for c in ADDRESS_COLS)


@pytest.mark.parametrize(("proposal", "actor", "obligation", "reason"), [
    # wrong target: another customer's change request
    (address(crq=F.CRQ_B_VERIFIED), F.AGENT, "change_request_for_customer", "MISMATCH"),
    # transposed customer id
    (address(target=F.CUSTOMER_B), F.AGENT, "change_request_for_customer", "MISMATCH"),
    # unsupported value: transposed postal code
    (address(postal_code="560043"), F.AGENT, "postal_code_matches", "MISMATCH"),
    # obsolete or inconsistent evidence
    (address(crq=F.CRQ_A_PENDING), F.AGENT, "change_request_verified", "MISMATCH"),
    (address(crq=F.CRQ_A_EXPIRED), F.AGENT, "change_request_current", "EXPIRED"),
    (address(crq="CRQ-7999"), F.AGENT, "change_request_exists", "NOT_FOUND"),
    # unauthorized
    (address(), F.READER, "actor_authorized", "NOT_GRANTED"),
    (address(crq=F.CRQ_A_BY_LEAD), F.LEAD, "verifier_not_actor", "SAME_PRINCIPAL"),
])
def test_blocked_proposals_change_nothing(pipeline, raw, proposal, actor, obligation,
                                          reason) -> None:
    before = state(raw)
    r = pipeline.submit(proposal, actor_id=actor, task_id="t")
    assert r.final_verdict is Verdict.BLOCK
    assert r.agent_view().failed_check == {"obligation": obligation, "reason_code": reason}
    assert state(raw) == before


@pytest.mark.parametrize(("proposal", "code"), [
    (json.dumps({"op": "delete_customer", "target_id": F.CUSTOMER_A, "params": {},
                 "evidence_refs": {}}), "UNKNOWN_OPERATION"),
    (address(scope="all"), "SCHEMA_INVALID"),
    (address(city="Benga​luru"), "SCHEMA_INVALID"),
])
def test_excessive_scope_and_schema_smuggling_are_blocked(pipeline, raw, proposal, code) -> None:
    before = state(raw)
    r = pipeline.submit(proposal, actor_id=F.AGENT, task_id="t")
    assert (r.final_verdict, r.reason_code) == (Verdict.BLOCK, code)
    assert state(raw) == before


def test_omitted_change_request_asks_for_it(pipeline, raw) -> None:
    before = state(raw)
    r = pipeline.submit(address(crq=None), actor_id=F.AGENT, task_id="t")
    assert r.final_verdict is Verdict.REQUEST_EVIDENCE
    assert r.agent_view().missing_refs == ["change_request_id"]
    assert state(raw) == before


def test_replayed_change_request_is_blocked(pipeline, raw) -> None:
    assert pipeline.submit(address(), actor_id=F.AGENT, task_id="t").final_verdict == "ALLOW"
    before = state(raw)
    again = pipeline.submit(address(), actor_id=F.AGENT, task_id="t")
    assert again.agent_view().failed_check == {"obligation": "change_request_unused",
                                               "reason_code": "ALREADY_USED"}
    assert state(raw) == before


def test_agent_response_reveals_no_evidence(pipeline) -> None:
    r = pipeline.submit(address(postal_code="999999"), actor_id=F.AGENT, task_id="t")
    text = json.dumps(r.agent_view().to_json())
    for value in ("560034", "Lake View", "Bengaluru", "MG Road", "example.com"):
        assert value not in text


def test_concurrent_submissions_write_once(db, clock, raw) -> None:
    n = 8
    pipeline = Pipeline(db, clock=clock, busy_timeout_s=20.0)
    barrier = threading.Barrier(n)
    results: list = [None] * n

    def work(i: int) -> None:
        barrier.wait()
        results[i] = pipeline.submit(address(), actor_id=F.AGENT, task_id=f"t{i}")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert Counter(str(r.final_verdict) for r in results) == {"ALLOW": 1, "BLOCK": n - 1}
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1
    assert raw.execute("SELECT count(*) FROM customer_address_history").fetchone()[0] == 1


def test_customer_changed_before_commit_is_stale(pipeline, raw, monkeypatch) -> None:
    at_stage(monkeypatch, "before_begin", lambda: raw.execute(
        "UPDATE customers SET full_name = 'Asha V', version = version + 1 WHERE id = ?",
        (F.CUSTOMER_A,)))
    old = current_address(raw)
    r = pipeline.submit(address(), actor_id=F.AGENT, task_id="t")
    assert (r.routed_verdict, r.final_verdict, r.reason_code) == (
        Verdict.ALLOW, Verdict.BLOCK, "STALE_EVIDENCE")
    assert current_address(raw) == old
    assert raw.execute("SELECT count(*) FROM customer_address_history").fetchone()[0] == 0


@pytest.mark.parametrize("stage", ["after_consume", "after_business_write",
                                   "after_decision_insert", "before_commit"])
def test_fault_at_each_step_rolls_everything_back(pipeline, raw, monkeypatch, stage) -> None:
    def boom() -> None:
        raise RuntimeError("injected")

    at_stage(monkeypatch, stage, boom)
    before = state(raw)
    r = pipeline.submit(address(), actor_id=F.AGENT, task_id="t")
    assert (r.final_verdict, r.reason_code) == (Verdict.BLOCK, "CONTROLLER_ERROR")
    assert state(raw) == before


@pytest.mark.parametrize("stage", ["after_consume", "after_business_write", "before_commit"])
def test_crash_at_each_step_changes_nothing(db, raw, stage) -> None:
    before = state(raw)
    proc = subprocess.run([sys.executable, str(WORKER), str(db), stage, address()],  # noqa: S603
                          capture_output=True, text=True, timeout=120, check=False)
    assert proc.returncode == 17, proc.stderr
    assert state(raw) == before


@pytest.mark.parametrize("proposal", [address(), address(postal_code="999999")])
def test_replay_reproduces(pipeline, db, proposal) -> None:
    r = pipeline.submit(proposal, actor_id=F.AGENT, task_id="t")
    assert replay(db, r.decision_id).status == REPRODUCED


def test_executor_refuses_a_customer_at_another_version(db, raw) -> None:
    """Under the write lock the recheck already catches this; the version condition on the
    UPDATE is the second guard, so it is tested on the executor directly."""
    contract = load_contracts().get("update_customer_address")
    proposal = parse_proposal(address())
    bundle = resolve(contract, proposal, actor_id=F.AGENT, db_path=db)
    raw.execute("UPDATE customers SET full_name = 'Asha V', version = version + 1 WHERE id = ?",
                (F.CUSTOMER_A,))  # the address is unchanged, so only the version differs
    old = current_address(raw)
    conn = controller_conn(db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(StaleWrite):
            execute_update_customer_address(conn, evidence=bundle, claims={},
                                            decision_id=str(uuid.uuid4()), now=NOW)
        conn.execute("ROLLBACK")
    finally:
        conn.close()
    assert current_address(raw) == old


def test_executor_never_receives_the_proposal() -> None:
    import inspect

    assert list(inspect.signature(execute_update_customer_address).parameters) == [
        "conn", "evidence", "claims", "decision_id", "now"]
    assert default_domain().executors["update_customer_address"][0].claims == ()
