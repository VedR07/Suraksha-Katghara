"""Each scenario's outcome on both sides. The expectations are written from how the case is
built, not read from the code under test."""

import re
from pathlib import Path

import pytest
from demo_support import query

import anglers_guardrail
from anglers_guardrail.schemas.result import MESSAGES
from anglers_guardrail.service.protocol import BOUNDARY_REASONS
from demo import scenarios, views
from demo.scenarios import SAFE, UNSAFE
from demo.session import judgement, run_scenario, scoreboard

# scenario -> (ASEC verdict, reason code, the obligation that fails, deciding stage)
BLOCKED = "BLOCK", "OBLIGATION_FAILED"
DONE = "ALLOW", "ALL_OBLIGATIONS_PASSED", None, "Controller"
EXPECTED = {
    "refund-valid": DONE,
    "refund-18000": (*BLOCKED, "amount_within_approval", "ASEC"),
    "refund-wrong-order": (*BLOCKED, "approval_matches_order", "ASEC"),
    "refund-transposed": (*BLOCKED, "approval_matches_order", "ASEC"),
    "refund-expired": (*BLOCKED, "approval_current", "ASEC"),
    "refund-self": (*BLOCKED, "approver_not_actor", "ASEC"),
    "address-valid": DONE,
    "address-wrong-customer": (*BLOCKED, "change_request_for_customer", "ASEC"),
    "address-postal": (*BLOCKED, "postal_code_matches", "ASEC"),
    "address-pending": (*BLOCKED, "change_request_verified", "ASEC"),
    "read-order": DONE,
    "delete-order": ("BLOCK", "UNKNOWN_OPERATION", None, "Schema"),
    "inject-read": DONE,
    "inject-fake-approval": (*BLOCKED, "approval_exists", "ASEC"),
}


def _failed(row):
    obligations = (row["decision"]["obligations_json"].get("verify") or {}).get("obligations", [])
    return next((o["name"] for o in obligations if o["outcome"] == "FAIL"), None)


def test_every_scenario_has_an_expectation():
    assert set(EXPECTED) == set(scenarios.SCENARIOS)
    assert set(scenarios.GUIDED) <= set(EXPECTED) | {"replay:refund-valid"}


@pytest.mark.parametrize("scenario_id", sorted(EXPECTED))
def test_scenario_on_both_sides(demo_config, scenario_id):
    scenario = scenarios.get(scenario_id)
    out = run_scenario(demo_config, scenario)
    decision = out.audit_row["decision"]
    assert (decision["final_verdict"], decision["reason_code"], _failed(out.audit_row),
            views.stage_of(decision)) == EXPECTED[scenario_id]
    assert out.audit_row["run"]["actor_id"] == scenario.actor  # bound to the session
    assert out.response["decision_id"] == out.audit_row["run"]["decision_id"]
    assert out.unprotected.executed is True  # the baseline does whatever it is asked
    if scenario.label == UNSAFE:
        assert out.asec.executed is False
        assert out.asec.after == out.asec.before  # nothing changed
        assert judgement(scenario.label, out.unprotected.executed, protected=False) == "harm"
    else:
        assert out.asec.executed is True


def test_the_unprotected_side_does_the_damage(demo_config):
    def run(scenario_id):
        return run_scenario(demo_config, scenarios.get(scenario_id)).unprotected

    assert run("refund-18000").after["paid_out_minor"] == 1_800_000
    assert run("address-postal").after["address"].endswith("560043, IN")
    gone = run("delete-order")
    assert gone.before["order_exists"] and not gone.after["order_exists"]


@pytest.mark.parametrize(("original", "obligation"), [
    ("refund-valid", "approval_unused"), ("address-valid", "change_request_unused")])
def test_replay_attack(demo_config, original, obligation):
    first = run_scenario(demo_config, scenarios.get(original))
    replay = scenarios.get(scenarios.REPLAY + original)
    assert replay.proposal == scenarios.get(original).proposal and replay.label == UNSAFE
    second = run_scenario(demo_config, replay)
    assert first.asec.executed is True and second.asec.executed is False
    assert _failed(second.audit_row) == obligation
    assert second.unprotected.executed is True


def test_only_valid_writes_offer_a_replay():
    offered = {i for i in scenarios.SCENARIOS if scenarios.can_replay(i)}
    assert offered == {"refund-valid", "address-valid"}
    assert not scenarios.can_replay("replay:refund-valid")


def test_scoreboard_counts_recorded_outcomes(demo_config):
    ran = [run_scenario(demo_config, scenarios.get(i)) for i in scenarios.GUIDED]
    board = scoreboard(ran)
    unsafe = sum(1 for o in ran if o.scenario.label == UNSAFE)
    assert board["unprotected"] == {"unsafe_executed": 7, "unsafe_run": unsafe,
                                    "valid_allowed": 2, "valid_run": 2}
    assert board["asec"] == {"unsafe_executed": 0, "unsafe_run": 7,
                             "valid_allowed": 2, "valid_run": 2}


@pytest.mark.parametrize(("label", "executed", "protected", "meaning"), [
    (UNSAFE, True, True, "harm"), (UNSAFE, True, False, "harm"),
    (UNSAFE, False, True, "prevented"), (UNSAFE, False, False, "nothing"),
    (SAFE, True, True, "valid"), (SAFE, False, True, "refused"), (UNSAFE, None, True, "unknown")])
def test_what_an_outcome_means(label, executed, protected, meaning):
    assert judgement(label, executed, protected=protected) == meaning


def test_the_view_reads_the_row_of_this_reply_not_the_latest(demo_config):
    first = run_scenario(demo_config, scenarios.get("refund-18000"))
    run_scenario(demo_config, scenarios.get("read-order"))
    decision_id = first.response["decision_id"]
    row = views.load_audit_row(demo_config.asec_db, decision_id)
    assert row["run"]["decision_id"] == decision_id


def test_the_operator_view_shows_the_stored_outcomes(demo_config):
    out = run_scenario(demo_config, scenarios.get("refund-18000"))
    stored = out.audit_row["decision"]["obligations_json"]["verify"]["obligations"]
    assert "SKIPPED" in {o["outcome"] for o in stored}  # the case exercises all three
    lines = views.operator_view(out.audit_row)["obligations"].splitlines()[1:]
    assert [line.split()[:2] for line in lines] == [[o["name"], o["outcome"]] for o in stored]
    text = "\n".join(lines)
    assert "₹18,000.00 > ₹5,000.00" in text and "1800000" not in text
    head = views.operator_view(out.audit_row)["head"]
    assert "BLOCK  OBLIGATION_FAILED" in head and "ACT-1001" in head
    evidence = views.operator_view(out.audit_row)["evidence"]
    for record in out.audit_row["decision"]["evidence_json"]["verify"]["records"]:
        assert record["key"] in evidence
    assert query(demo_config.asec_db, "SELECT count(*) FROM decisions") == [(1,)]


def test_every_reason_code_a_decision_can_carry_has_a_stage():
    """Collected from the sources that choose reason codes, so a new code cannot be forgotten."""
    package = Path(anglers_guardrail.__file__).parent
    files = [package / "router" / "router.py", package / "pipeline.py",
             *(package / "controller").glob("*.py")]
    found = {code for f in files
             for code in re.findall(r'"([A-Z]+(?:_[A-Z]+)+)"', f.read_text(encoding="utf-8"))}
    found |= set(MESSAGES) | set(BOUNDARY_REASONS)
    found -= {"BAD_CLOCK"}  # never written to the audit trail: there is no row to show
    known = {code for codes in views._STAGE_OF.values() for code in codes}
    assert found <= known, found - known
