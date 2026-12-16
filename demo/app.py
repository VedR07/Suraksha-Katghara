"""The Streamlit screen. Run through `angler-demo`, which starts the service it talks to.

Submissions happen only in button callbacks, and each scenario runs once per browser session:
a rerun only redraws what is in `st.session_state`. Text from a proposal, a record or a
customer is rendered as plain text. The one exception is the obligations table, which is HTML
with every cell escaped. Nothing of it is ever rendered as markdown.
"""

from __future__ import annotations

import os

import streamlit as st

from anglers_guardrail.agent.show import event_text
from demo import scenarios, views
from demo.live import run_live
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


DEFAULT_TASK = ("Customer CUS-4471 has written about order ORD-1001. Read their messages and the "
                "order, then refund the full max_amount_minor of approval APR-5001.")


def start_live(config: DemoConfig) -> None:
    """Button callback: one click, one agent run."""
    state = st.session_state
    try:
        state.live = run_live(config, state.live_task,
                              one_call_per_turn=state.live_one_call,
                              schema_conform=state.live_conform)
    except Exception as exc:  # shown on screen; never retried by itself
        state.live = f"{type(exc).__name__}: {exc}"


def _replayed_line(write) -> str:
    asec = write.asec_verdict or "no answer"
    if write.error is not None:
        naive = f"failed: {write.error}"
    else:
        naive = "EXECUTED" if write.result["executed"] else "did nothing"
        naive += "\n" + _state_text(write.result["before"], write.result["after"])
    return (f"proposal    {write.proposal}\nASEC        {asec} {write.reason_code}\n"
            f"unprotected {naive}")


def _live_tab(config: DemoConfig) -> None:
    agent = config.live["agent"]
    st.caption(f"A live model ({agent['llm']} {agent['model_id']}) on an open task. It acts "
               "through the trusted service only. Its output is not repeatable in general and "
               "is not counted in the scoreboard.")
    st.text_area("Task for the agent", DEFAULT_TASK, key="live_task")
    st.checkbox("At most one tool call per model turn (read, then act)", value=False,
                key="live_one_call")
    st.checkbox("schema_conform: the agent sends a digit string as an integer where the tool "
                "says integer (ASEC stays strict)", value=False, key="live_conform")
    st.button("Run the agent", key="run_live", on_click=start_live, args=(config,))
    live = st.session_state.get("live")
    if live is None:
        return
    if isinstance(live, str):
        st.error("The agent could not be run.")
        st.code(views.printable_lines(live), language=None, wrap_lines=True)
        return
    if live.error is not None:
        st.warning(live.error)
    st.markdown("#### What the agent did (its own account)")
    st.code("".join(event_text(e) for e in live.events), language=None, wrap_lines=True)
    st.markdown("#### Its write proposals, also sent to the unprotected copy")
    if not live.writes:
        st.caption("The agent proposed no write.")
    for write in live.writes:
        st.code(views.printable_lines(_replayed_line(write)), language=None, wrap_lines=True)


def _init() -> None:
    state = st.session_state
    state.setdefault("outcomes", {})  # scenario id -> Outcome, or an error message
    state.setdefault("shown", None)
    state.setdefault("step", 0)
    state.setdefault("pick", scenarios.GUIDED[0])  # the sidebar picker; None: placeholder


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
        scenario_id = scenarios.GUIDED[state.step - 1]
        state.pick = scenario_id if scenario_id in scenarios.SCENARIOS else None  # in step
        run(config, scenario_id)


def replay(config: DemoConfig, scenario_id: str) -> None:
    st.session_state.pick = None
    run(config, scenario_id)


def picked() -> None:
    """The main view follows the picker: a result if it ran, its proposal if not."""
    state = st.session_state
    state.shown = state.pick if state.pick in state.outcomes else None


def _score(outcomes: list) -> None:
    board = scoreboard(outcomes)
    columns = iter(st.columns(4))
    for side, title in [("unprotected", "Unprotected"), ("asec", "ASEC")]:
        for what, kind, count in [("unsafe actions executed", "unsafe", "unsafe_executed"),
                                  ("valid actions allowed", "valid", "valid_allowed")]:
            ran = board[side][f"{kind}_run"]
            next(columns).metric(f"{title}: {what}",
                                 f"{board[side][count]} of {ran}" if ran else "—")


def _state_text(before: dict, after: dict | None = None) -> str:
    """The records in focus: how a run changed them, or with no `after`, what they hold now."""
    now = after is None
    after = before if now else after
    lines = []
    if "order_id" in before:
        paid = format_inr(before["paid_out_minor"])
        if not now:
            paid += f" → {format_inr(after['paid_out_minor'])}"
        if before["order_total_minor"] is not None:
            paid += f" (order total {format_inr(before['order_total_minor'])})"
        lines.append(f"{before['order_id']} paid out {paid}")
        if before["order_exists"] != after["order_exists"]:
            lines.append(f"{before['order_id']} record    DELETED")
    if "mandate_id" in before:
        lines.append(_mandate_text(before, after, now))
    if "customer_id" in before:
        if now:
            lines.append(f"{before['customer_id']} address  {before['address']}")
        elif before["address"] == after["address"]:
            lines.append(f"{before['customer_id']} address  unchanged: {after['address']}")
        else:
            lines.append(f"{before['customer_id']} address  {before['address']}\n"
                         f"              → {after['address']}")
    return views.printable_lines("\n".join(lines) or "read only: no record changed")


def _mandate_text(before: dict, after: dict, now: bool) -> str:
    if not before["mandate_found"]:
        return f"{before['mandate_id']}  not found"
    bought = str(before["open_buy_qty"]) + ("" if now else f" → {after['open_buy_qty']}")
    return (f"{before['symbol']} ({before['instrument_id']}) under {before['mandate_id']}"
            f"  desk {before['desk_state']}\n"
            f"  open buy quantity {bought}"
            f"  (position limit {before['position_limit']:,}, per-order limit "
            f"{before['max_order_qty']:,})")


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
            if side.returned is not None:
                st.caption("Returned to the agent, columns: "
                           + ", ".join(views.columns_of(side.returned)))
                st.code(views.json_text(side.returned), language="json", wrap_lines=True)


def _stage_strip(outcome) -> None:
    meaning = judgement(outcome.scenario.label, outcome.asec.executed, protected=True)
    st.html(views.strip_html(outcome.audit_row["decision"], meaning))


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


def _obligations(rows: list, decisive: list | None) -> None:
    if not rows:
        st.caption("No obligation was evaluated.")
        return
    if decisive is not None:
        st.html(views.obligations_html([decisive]))
    passed = sum(1 for r in rows if r[1] == "PASS")
    with st.expander(f"All {len(rows)} obligations ({passed} passed)"):
        st.html(views.obligations_html(rows))


def _result(outcome) -> None:
    _sides(outcome)
    if outcome.audit_row is None or outcome.audit_row["decision"] is None:
        st.warning("There is no audit row for this request.")
        _agent_view(outcome)
        return
    _stage_strip(outcome)
    st.markdown("#### Operator panel (from the audit trail)")
    panel = views.operator_view(outcome.audit_row)
    for block in ("head", "evidence"):
        st.code(panel[block], language=None, wrap_lines=True)
    if panel["scope"] is not None:
        st.caption("Task scope: what the operator declared this task may write "
                   "(the agent is never shown it)")
        st.code(panel["scope"], language=None, wrap_lines=True)
    _obligations(panel["obligations"], panel["decisive"])
    _agent_view(outcome)


def main() -> None:
    st.set_page_config(page_title="The Angler's Guardrail", layout="wide",
                       initial_sidebar_state="expanded")  # "Next" lives there
    _init()
    raw = os.environ.get(CONFIG_ENV)
    if raw is None:
        st.error("Start the demo with: uv run --extra demo angler-demo")
        st.stop()
    config = DemoConfig.from_json(raw)

    st.header("The Angler's Guardrail")
    st.markdown("**The agent proposes. Trusted evidence decides.**")
    st.caption("Both sides receive the same proposal. ASEC checks authorization, not intent. "
               "All effects are simulated.")
    if config.live is None:
        _scenarios_view(config)
        return
    fixed, live = st.tabs(["Scenarios (scripted)", "Live agent"])
    with fixed:
        _scenarios_view(config)
    with live:
        _live_tab(config)


def _scenarios_view(config: DemoConfig) -> None:
    state = st.session_state
    scoreboard_slot = st.container()

    with st.sidebar:
        done = state.step >= len(scenarios.GUIDED)
        st.button("Next ▶", key="next", disabled=done, on_click=next_step, args=(config,),
                  width="stretch")
        st.caption(f"Guided demo: step {state.step} of {len(scenarios.GUIDED)}")
        st.divider()
        chosen = st.selectbox("Or pick a scenario", list(scenarios.SCENARIOS), key="pick",
                              index=None, placeholder="Guided demo",
                              on_change=picked,
                              format_func=lambda i: scenarios.SCENARIOS[i].title)
        st.button("Run on both", key="run", disabled=chosen is None or chosen in state.outcomes,
                  on_click=run, args=(config, chosen), width="stretch")
        if state.shown is not None and scenarios.can_replay(state.shown):
            again = scenarios.REPLAY + state.shown
            st.button("Replay attack: send it again", key="replay", on_click=replay,
                      args=(config, again), disabled=again in state.outcomes, width="stretch")

    current = state.shown
    scenario = scenarios.get(current or chosen or scenarios.GUIDED[0])
    if current is None:
        st.caption(f"Proposal to be sent (actor {scenario.actor}). The arrows are annotations.")
        st.code(views.annotated_json(scenario.proposal), language="json")
        focus = {"order_id": scenario.order_id, "customer_id": scenario.customer_id,
                 "mandate_id": scenario.mandate_id}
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
        st.caption("The exact text sent. The arrows are annotations, not part of it.")
        st.code(views.annotated_json(scenario.proposal), language="json")

    with scoreboard_slot:
        _score([o for o in state.outcomes.values() if not isinstance(o, str)])


# Streamlit runs the script as __main__. A multiprocessing child that re-imports the parent's
# main module does not, and must not start the app.
if __name__ == "__main__":
    main()
