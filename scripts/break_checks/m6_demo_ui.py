"""M6 break checks (demo UI). Run from anywhere: uv run scripts/break_checks/m6_demo_ui.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

APP = "demo/app.py"
VIEWS = "demo/views.py"
LAUNCH = "demo/launch.py"
TESTS = ("tests/demo",)

BREAKS = [
    Break("(1) a request is sent while the page renders", APP,
          "    current = state.shown\n",
          "    run(config, chosen)\n    current = state.shown\n", tests=TESTS),
    Break("(2) no already-ran guard", APP,
          "    if scenario_id in state.outcomes:\n        return\n", "", tests=TESTS),
    Break("(3) the UI imports a writing connection factory", VIEWS,
          "import integrity_read_conn\n", "import controller_conn, integrity_read_conn\n",
          tests=TESTS),
    Break("(4) the ASEC side has the pipeline at hand", "demo/session.py",
          "from demo import views\n",
          "from anglers_guardrail.pipeline import Pipeline  # noqa: F401\nfrom demo import views\n",
          tests=TESTS),
    Break("(5) customer text rendered as markdown", APP,
          "            st.code(views.printable_lines(\n"
          "                f\"{item['id']}  {item['channel']}  {item['received_at']}\\n"
          "{item['text']}\"),\n"
          "                language=None, wrap_lines=True)\n",
          "            st.markdown(item['text'], unsafe_allow_html=True)\n", tests=TESTS),
    Break("(6) a SKIPPED obligation shown as PASS", VIEWS,
          '        obligations.append([o["name"], o["outcome"], note])\n',
          '        shown = o["outcome"].replace("SKIPPED", "PASS")\n'
          '        obligations.append([o["name"], shown, note])\n',
          tests=TESTS),
    Break("(7) the panel reads the latest decision, not the reply's", VIEWS,
          "    return read_audit_row(db_path, decision_id)\n",
          "    conn = integrity_read_conn(db_path)\n"
          "    latest = conn.execute(\n"
          '        "SELECT decision_id FROM pipeline_runs ORDER BY rowid DESC").fetchone()[0]\n'
          "    conn.close()\n"
          "    return read_audit_row(db_path, latest)\n", tests=TESTS),
    Break("(8) both sides use one database", LAUNCH,
          "unprotected_db.resolve(), sessions, live)", "asec_db.resolve(), sessions, live)",
          tests=TESTS),
    Break("(9) Streamlit listens on every interface", LAUNCH,
          '            "--server.address", "127.0.0.1", "--server.port", str(port),\n',
          '            "--server.port", str(port),\n', tests=TESTS),
    Break("(10) reset ignores the lock", LAUNCH,
          "        with lock(args.dir):\n", "        with contextlib.nullcontext():\n",
          tests=TESTS),
    Break("(11) the runtime package imports eval", "src/anglers_guardrail/clock.py",
          "class SystemClock:\n", "import eval.baselines\n\n\nclass SystemClock:\n",
          tests=TESTS),
    Break("(12) Western digit grouping", "demo/money.py",
          "        groups.append(head[-2:])\n        head = head[:-2]\n",
          "        groups.append(head[-3:])\n        head = head[:-3]\n", tests=TESTS),
    Break("(13) no entry-point guard: a spawned child starts the app", APP,
          'if __name__ == "__main__":\n    main()\n', "main()\n", tests=TESTS),
    Break("(14) obligation cells not escaped", VIEWS,
          "html.escape(printable(c))", "printable(c)", tests=TESTS),
    Break("(15) rupees substituted into the shown JSON", VIEWS,
          'else f"{line}  ← {format_inr(int(found[1]))}")',
          "else line.replace(found[1], format_inr(int(found[1]))))", tests=TESTS),
    Break("(16) the picker does not follow the guided step", APP,
          "        state.pick = scenario_id if scenario_id in scenarios.SCENARIOS else None"
          "  # in step\n", "", tests=TESTS),
    Break("(17) stages after the deciding one are ticked", VIEWS,
          '"passed" if i < at and ran[stage] else "later"',
          '"passed" if ran[stage] else "later"', tests=TESTS),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
