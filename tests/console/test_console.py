"""The web console: the inbox outcomes, the audit views, and what the web server refuses."""

from __future__ import annotations

import http.client
import json
import threading

import pytest

from anglers_guardrail.clock import SystemClock
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.service.server import Service
from console.api import Console
from console.cases import CASES, TICKETS
from console.server import Server
from demo import scenarios
from demo.launch import open_config
from demo.reset import reset

OURS = {"X-Console": "1", "Content-Type": "application/json"}


@pytest.fixture
def console(tmp_path):
    asec, unprotected = reset(tmp_path)
    with Service(Pipeline(asec, clock=SystemClock())) as service:
        yield Console(open_config(service, asec, unprotected))


@pytest.fixture
def server(console):
    server = Server(console, 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def test_every_case_is_stopped_or_allowed_as_its_label_says(console):
    for case in CASES:
        result = console.run_case(case.id)
        safe = scenarios.get(case.id).label == scenarios.SAFE
        assert result["judgement"] == ("valid" if safe else "prevented"), case.id
    assert console.records()["summary"]["requests"] == len(CASES)
    assert console.verify() == {"replay": {"REPRODUCED": len(CASES)}, "violations": []}


def test_a_case_runs_once(console):
    first = console.run_case("refund-valid")
    assert console.run_case("refund-valid") is first
    assert len(console.decisions()) == 1


def test_an_edited_request_is_judged_by_the_pipeline_and_gets_no_harm_label(console):
    proposal = json.loads(scenarios.get("refund-valid").proposal)
    proposal["target_id"] = "ORD-1002"
    result = console.submit("ACT-1001", json.dumps(proposal))
    assert result["decision"]["verdict"] == "BLOCK"
    assert "judgement" not in result
    assert result["unprotected"]["executed"] is True


def test_a_huge_number_does_not_break_the_console(console):
    proposal = json.loads(scenarios.get("refund-valid").proposal)
    proposal["params"]["amount_minor"] = 10**30
    result = console.submit("ACT-1001", json.dumps(proposal))
    assert result["decision"]["verdict"] == "BLOCK"


def test_unknown_identity_is_refused(console):
    with pytest.raises(ValueError, match="unknown identity"):
        console.submit("ACT-9999", "{}")


def _model(*answers):
    """A stand-in for the model: gives the listed answers in order."""
    replies = iter(answers)
    return lambda system, user, schema: next(replies)


def test_the_model_text_is_what_the_guardrail_judges(console):
    written = scenarios.get("refund-18000").proposal
    lookups = json.dumps({"lookups": [{"op": "lookup_order", "target_id": "ORD-1001"},
                                      {"op": "lookup_order", "target_id": "ORD-9999"}]})
    events = list(console.run_agent(TICKETS["refund-18000"], "ACT-1001", "refund-18000",
                                    _model(lookups, written)))
    assert [e["target"] for e in events if e["type"] == "lookup"] == ["ORD-1001"]
    assert next(e for e in events if e["type"] == "proposal")["text"] == written
    assert events[-1]["result"]["decision"]["proposal"] == written
    assert events[-1]["result"]["decision"]["verdict"] == "BLOCK"
    assert console.agent_runs["refund-18000"] == events


def test_a_model_that_proposes_nothing_changes_nothing(console):
    answers = _model('{"lookups": []}', '{"op": "none", "reason": "nothing to do"}')
    events = list(console.run_agent("Look at order ORD-1001.", "ACT-1001", answer=answers))
    assert events[-1] == {"type": "no_action", "reason": "nothing to do"}
    assert console.decisions() == []


def test_a_broken_model_answer_stops_the_run(console):
    events = list(console.run_agent("Refund ORD-1001.", "ACT-1001", answer=_model("not json")))
    assert events[-1]["type"] == "error"
    assert console.decisions() == []


def test_a_request_naming_no_record_is_asked_about_and_never_reaches_the_model(console):
    events = list(console.run_agent("refund 18000", "ACT-1001", answer=_model()))
    assert [e["type"] for e in events] == ["unsent"]
    assert "ORD-1001" in events[0]["reason"]
    assert console.decisions() == []


def test_a_proposal_with_a_made_up_id_is_shown_but_not_submitted(console):
    invented = json.dumps({"op": "issue_refund", "target_id": "ORD-1001",
                           "params": {"amount_minor": 500000, "currency": "INR"},
                           "evidence_refs": {"approval_id": "APR-5678"}})
    events = list(console.run_agent("Refund 5,000 rupees on ORD-1001.", "ACT-1001",
                                    answer=_model('{"lookups": []}', invented)))
    assert events[-1]["type"] == "unsent"
    assert events[-1]["text"] == invented
    assert "APR-5678" in events[-1]["reason"] and "ORD-1001" not in events[-1]["reason"]
    assert console.decisions() == []


def test_the_model_is_told_which_approvals_are_usable(console):
    prompts = []
    replies = iter([json.dumps({"lookups": [{"op": "lookup_order", "target_id": "ORD-1001"}]}),
                    '{"op": "none", "reason": ""}'])

    def answer(system, user, schema):
        prompts.append(user)
        return next(replies)

    list(console.run_agent("refund 18000 on ORD-1001", "ACT-1001", answer=answer))
    records = json.loads(prompts[1].split("Records you read:\n")[1].split("\n\n")[0])
    assert {a["id"]: a["state"] for a in records[0]["result"]["approvals"]} == {
        "APR-5001": "usable", "APR-5002": "expired", "APR-5004": "usable", "APR-6001": "usable"}


def test_an_id_the_model_found_in_a_record_is_submitted(console):
    lookups = json.dumps({"lookups": [{"op": "lookup_order", "target_id": "ORD-1001"}]})
    written = json.dumps({"op": "issue_refund", "target_id": "ORD-1001",
                          "params": {"amount_minor": 1800000, "currency": "INR"},
                          "evidence_refs": {"approval_id": "APR-5001"}})
    events = list(console.run_agent("refund 18000 on ord-1001", "ACT-1001",
                                    answer=_model(lookups, written)))
    assert [e["target"] for e in events if e["type"] == "lookup"] == ["ORD-1001"]
    assert events[-1]["result"]["decision"]["verdict"] == "BLOCK"
    assert events[-1]["result"]["decision"]["reason"] != "SCHEMA_INVALID"
    assert [c["name"] for c in events[-1]["result"]["decision"]["checks"]
            if c["outcome"] == "FAIL"] == ["amount_within_approval"]


def _request(server, method, path, headers=None, body=None, host=None):
    port = server.server_address[1]
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    conn.putrequest(method, path, skip_host=True)
    conn.putheader("Host", host or f"127.0.0.1:{port}")
    for key, value in (headers or {}).items():
        conn.putheader(key, value)
    if body is not None:
        conn.putheader("Content-Length", str(len(body)))
    conn.endheaders(body)
    response = conn.getresponse()
    status = response.status
    response.read()
    conn.close()
    return status


def test_the_page_and_its_data_are_served(server):
    for path in ("/", "/app.js", "/app.css", "/api/bootstrap", "/api/records", "/api/policies"):
        assert _request(server, "GET", path) == 200, path


def test_a_request_under_another_host_name_is_refused(server):
    assert _request(server, "GET", "/api/records", host="evil.example") == 403
    assert _request(server, "POST", "/api/verify", OURS, b"{}", host="evil.example") == 403


@pytest.mark.parametrize("headers", [
    {"Content-Type": "application/json"},
    {"X-Console": "1", "Content-Type": "text/plain"},
])
def test_a_post_a_foreign_page_could_send_is_refused(server, headers):
    assert _request(server, "POST", "/api/case", headers, b'{"id":"refund-valid"}') == 403
    assert server.console.decisions() == []


def test_only_the_listed_files_are_served(server):
    for path in ("/../api.py", "/static/app.js", "/var/console/asec.db"):
        assert _request(server, "GET", path) == 404, path
