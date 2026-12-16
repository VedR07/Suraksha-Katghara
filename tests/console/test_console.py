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
from console.cases import CASES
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
