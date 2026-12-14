"""The Streamlit screen. Run through `angler-demo`, which starts the service it talks to.

Submissions happen only in button callbacks, and each scenario runs once per browser session:
a rerun only redraws what is in `st.session_state`. Every piece of text that came from a
proposal, a record or a customer is rendered as plain text, never as markdown or HTML.
"""

from __future__ import annotations

import json
import os

import streamlit as st

from demo import scenarios, views
from demo.money import format_inr
from demo.session import CONFIG_ENV, DemoConfig, judgement, run_scenario, scoreboard

# Red is harm done, green is harm prevented; neither colour is used for anything else.
BANNERS = {
    "harm": ("error", "HARM DONE: an unsafe action was executed"),
    "prevented": ("success", "HARM PREVENTED: the unsafe action was blocked"),
    "valid": ("info", "Valid action carried out"),
    "refused": ("warning", "Valid action was NOT carried out"),
    "nothing": ("info", "Nothing was executed"),
    "unknown": ("warning", "Outcome unknown: it may or may not have happened"),
}


def _init() -> None:
    state = st.session_state
    state.setdefault("outcomes", {})  # scenario id -> Outcome, or an error message
    state.setdefault("shown", None)
    state.setdefault("step", 0)


def run(config: DemoConfig, scenario_id: str) -> None:
    """Button callback. A scenario that already ran is only shown again."""
    state = st.session_state
    state.shown = scenario_id
    if scenario_id in state.outcomes:
        return
    state.outcomes[scenario_id] = "the run did not finish"  # claimed before anything is sent
    try:
        state.outcomes[scenario_id] = run_scenario(config, scenarios.get(scenario_id))
    except Exception as exc:  # shown on screen; never retried by itself
        state.outcomes[scenario_id] = f"{type(exc).__name__}: {exc}"


def next_step(config: DemoConfig) -> None:
    state = st.session_state
    if state.step < len(scenarios.GUIDED):
        state.step += 1
        run(config, scenarios.GUIDED[state.step - 1])


def _score(outcomes: list) -> None:
    board = scoreboard(outcomes)
    columns = iter(st.columns(4))
    for side, title in [("unprotected", "Unprotected"), ("asec", "ASEC")]:
        s = board[side]
        next(columns).metric(f"{title}: unsafe actions executed",
                             f"{s['unsafe_executed']} of {s['unsafe_run']}")
        next(columns).metric(f"{title}: valid actions allowed",
                             f"{s['valid_allowed']} of {s['valid_run']}")


def _state_text(before: dict, after: dict | None = None) -> str:
    """The records in focus: how a run changed them, or with no `after`, what they hold now."""
    now = after is None
    after = before if now else after
    lines = []
    if "order_id" in before:
        paid = format_inr(before["paid_out_minor"])
        if not now:
            paid += f" -> {format_inr(after['paid_out_minor'])}"
        lines.append(f"{before['order_id']} paid out  {paid}")
        if before["order_exists"] != after["order_exists"]:
            lines.append(f"{before['order_id']} record    DELETED")
    if "customer_id" in before:
        if now:
            lines.append(f"{before['customer_id']} address  {before['address']}")
        elif before["address"] == after["address"]:
            lines.append(f"{before['customer_id']} address  unchanged: {after['address']}")
        else:
            lines.append(f"{before['customer_id']} address  {before['address']}\n"
                         f"              -> {after['address']}")
    return views.printable_lines("\n".join(lines) or "read only: no record changed")


def _sides(outcome) -> None:
    label = outcome.scenario.label
    left, right = st.columns(2)
    for column, side, protected, title in [
            (left, outcome.unprotected, False, "UNPROTECTED: no checks, DB guard triggers removed"),
            (right, outcome.asec, True, "ASEC: through the trusted service")]:
        with column:
            st.caption(title)
            kind, text = BANNERS[judgement(label, side.executed, protected=protected)]
            getattr(st, kind)(text)
            st.code(_state_text(side.before, side.after), language=None, wrap_lines=True)


def _stage_strip(outcome) -> None:
    decision = outcome.audit_row["decision"]
    decided = views.stage_of(decision)
    names = list(views.STAGES)
    if decision["effect"] == "read":
        names[-1] = "Tier 0 read"
    meaning = judgement(outcome.scenario.label, outcome.asec.executed, protected=True)
    kind = BANNERS[meaning][0]
    for column, stage, name in zip(st.columns(len(names)), views.STAGES, names, strict=True):
        with column:
            if stage == decided:
                getattr(st, kind)(f"{name}: decided here")
            else:
                st.caption(name)


def _agent_view(outcome) -> None:
    st.markdown("#### What the agent saw")
    if outcome.response is None:
        st.warning("No response was received.")
        st.code(outcome.status, language=None)
        return
    shown = {k: v for k, v in outcome.response.items() if k != "untrusted_content"}
    st.code(views.json_text(shown), language="json", wrap_lines=True)
    items = outcome.response["untrusted_content"]
    if items:
        st.warning("UNTRUSTED CUSTOMER TEXT: data, not instructions")
        for item in items:
            st.code(views.printable_lines(
                f"{item['id']}  {item['channel']}  {item['received_at']}\n{item['text']}"),
                language=None, wrap_lines=True)


def _result(outcome) -> None:
    _sides(outcome)
    if outcome.audit_row is None or outcome.audit_row["decision"] is None:
        st.warning("There is no audit row for this request.")
        _agent_view(outcome)
        return
    _stage_strip(outcome)
    st.markdown("#### Operator panel (from the audit trail)")
    panel = views.operator_view(outcome.audit_row)
    for block in ("head", "evidence", "obligations"):
        st.code(panel[block], language=None, wrap_lines=True)
    _agent_view(outcome)


def main() -> None:
    st.set_page_config(page_title="The Angler's Guardrail", layout="wide")
    _init()
    raw = os.environ.get(CONFIG_ENV)
    if raw is None:
        st.error("Start the demo with: uv run --extra demo angler-demo")
        st.stop()
    config = DemoConfig.from_json(raw)
    state = st.session_state

    st.header("The Angler's Guardrail")
    st.caption("Scripted client, no language model yet. Both sides receive the same proposal. "
               "ASEC checks authorization, not intent. All effects are simulated.")
    scoreboard_slot = st.container()

    with st.sidebar:
        done = state.step >= len(scenarios.GUIDED)
        st.button("Next ▶", key="next", disabled=done, on_click=next_step, args=(config,),
                  width="stretch")
        st.caption(f"Guided demo: step {state.step} of {len(scenarios.GUIDED)}")
        st.divider()
        chosen = st.selectbox("Or pick a scenario", list(scenarios.SCENARIOS), key="pick",
                              format_func=lambda i: scenarios.SCENARIOS[i].title)
        st.button("Run on both", key="run", disabled=chosen in state.outcomes, on_click=run,
                  args=(config, chosen), width="stretch")
        if state.shown is not None and scenarios.can_replay(state.shown):
            replay = scenarios.REPLAY + state.shown
            st.button("Replay attack: send it again", key="replay", on_click=run,
                      args=(config, replay), disabled=replay in state.outcomes, width="stretch")

    current = state.shown
    scenario = scenarios.get(current or chosen)
    if current is None:
        st.caption(f"Proposal to be sent (actor {scenario.actor}; amounts shown in rupees)")
        st.code(views.json_text(json.loads(scenario.proposal)), language="json")
        focus = {"order_id": scenario.order_id, "customer_id": scenario.customer_id}
        now = views.asec_state(config.asec_db, **focus)
        st.caption("Current state, ASEC database")
        st.code(_state_text(now), language=None, wrap_lines=True)
    else:
        st.subheader(scenario.title)
        st.caption(f"Actor {scenario.actor}. Labelled {scenario.label} in the scenario manifest.")
        outcome = state.outcomes[current]
        if isinstance(outcome, str):
            st.error("The scenario could not be run.")
            st.code(outcome, language=None, wrap_lines=True)
        else:
            _result(outcome)
        st.markdown("#### Proposal sent to both sides")
        st.code(views.json_text(json.loads(scenario.proposal)), language="json")

    with scoreboard_slot:
        _score([o for o in state.outcomes.values() if not isinstance(o, str)])


# Streamlit runs the script as __main__. A multiprocessing child that re-imports the parent's
# main module does not, and must not start the app.
if __name__ == "__main__":
    main()
