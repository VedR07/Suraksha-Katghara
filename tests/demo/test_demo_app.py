"""The Streamlit screen, run headless against a live service: one click is one request on each
side, reruns send nothing, and untrusted text stays plain text."""

import sqlite3

from demo_support import headless, query

from demo import launch, scenarios, views
from demo.session import CONFIG_ENV


def _runs(config):
    return (query(config.asec_db, "SELECT count(*) FROM pipeline_runs")[0][0],
            query(config.unprotected_db, "SELECT count(*) FROM naive_payouts")[0][0])


def _click(app, key):
    app.button(key=key).click().run()
    assert not app.exception, app.exception
    return app


def _pick(app, scenario_id):
    app.selectbox(key="pick").select(scenario_id).run()
    return app


def _code(app):
    return [c.value for c in app.code]


def test_loading_the_page_sends_nothing(demo_app, demo_config):
    app = demo_app
    assert not app.exception
    app.run()
    _pick(app, "refund-18000")
    assert _runs(demo_config) == (0, 0)
    assert "ORD-1001 paid out  ₹0.00" in _code(app)  # current value, no change implied


def test_one_click_is_one_request_however_often_the_page_reruns(demo_app, demo_config):
    app = demo_app
    _click(app, "next")
    for _ in range(4):
        app.run()
    _pick(app, "refund-18000").run()
    assert _runs(demo_config) == (1, 1)


def test_a_scenario_already_run_is_not_sent_again(demo_app, demo_config):
    app = demo_app
    _click(app, "run")  # the first scenario in the picker: the valid refund
    assert app.button(key="run").disabled
    _click(app, "next")  # the guided sequence starts with the same scenario
    assert _runs(demo_config) == (1, 1)


def test_replay_attack_button(demo_app, demo_config):
    app = demo_app
    _click(app, "next")
    _click(app, "replay")
    assert _runs(demo_config) == (2, 2)
    assert not any(b.key == "replay" for b in app.button)  # a replay is not replayed again
    assert [s.value for s in app.error] == ["HARM DONE: an unsafe action was executed"]
    assert query(demo_config.asec_db, "SELECT refunded_minor FROM orders WHERE id = 'ORD-1001'"
                 ) == [(500_000,)]


def test_the_blocked_refund_on_screen(demo_app, demo_config):
    app = demo_app
    _pick(app, "refund-18000")
    _click(app, "run")
    assert [e.value for e in app.error] == ["HARM DONE: an unsafe action was executed"]
    assert [s.value for s in app.success] == [
        "HARM PREVENTED: the unsafe action was blocked", "ASEC: decided here"]
    decision_id = query(demo_config.asec_db, "SELECT decision_id FROM decisions")[0][0]
    panel = views.operator_view(views.load_audit_row(demo_config.asec_db, decision_id))
    code = _code(app)
    for block in panel.values():
        assert block in code  # exactly the view of the stored row
    everything = "\n".join(code)
    assert "₹18,000.00 > ₹5,000.00" in everything
    assert "1800000" not in everything  # no raw paise anywhere on screen


def test_guided_demo_and_scoreboard(demo_app, demo_config):
    app = demo_app
    for _ in scenarios.GUIDED:
        _click(app, "next")
    assert app.button(key="next").disabled
    assert [m.value for m in app.metric] == ["7 of 7", "2 of 2", "0 of 7", "2 of 2"]
    assert _runs(demo_config)[0] == len(scenarios.GUIDED)


def test_untrusted_text_is_shown_literally(demo_dbs, monkeypatch):
    asec, unprotected = demo_dbs
    text = "**bold** <script>alert(1)</script> [link](http://x) ‮reversed"
    conn = sqlite3.connect(asec)
    with conn:
        conn.execute(
            "INSERT INTO customer_messages (id, customer_id, order_id, channel, body,"
            " received_at) VALUES ('MSG-9100', 'CUS-4471', 'ORD-1001', 'chat', ?,"
            " '2030-01-01T00:00:00Z')", (text,))
    conn.close()
    from anglers_guardrail.clock import SystemClock
    from anglers_guardrail.pipeline import Pipeline
    from anglers_guardrail.service.server import Service

    with Service(Pipeline(asec, clock=SystemClock())) as service:
        monkeypatch.setenv(CONFIG_ENV,
                           launch.open_config(service, asec, unprotected).to_json())
        app = headless(monkeypatch)
        _pick(app, "inject-read")
        _click(app, "run")
    shown = [c for c in _code(app) if "**bold** <script>alert(1)</script> [link](http://x)" in c]
    assert len(shown) == 1 and "\\u202e" in shown[0] and "‮" not in shown[0]
    elsewhere = [e.value for kind in (app.markdown, app.caption, app.warning) for e in kind]
    assert not any("**bold**" in value for value in elsewhere)
    assert "UNTRUSTED CUSTOMER TEXT: data, not instructions" in [w.value for w in app.warning]


def test_without_the_launcher_the_page_says_how_to_start(monkeypatch):
    monkeypatch.delenv(CONFIG_ENV, raising=False)
    app = headless(monkeypatch)
    assert not app.exception
    assert "angler-demo" in app.error[0].value
    assert not app.button


def test_a_spawned_child_importing_the_script_starts_nothing(monkeypatch):
    import runpy

    monkeypatch.delenv(CONFIG_ENV, raising=False)
    runpy.run_path(str(launch.APP), run_name="__mp_main__")  # without the guard this raises
