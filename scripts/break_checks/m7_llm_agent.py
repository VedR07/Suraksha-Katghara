"""M7 break checks (LLM agent, clients, labeller). Run from anywhere:
uv run scripts/break_checks/m7_llm_agent.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

SRC = "src/anglers_guardrail"
TOOLS = f"{SRC}/agent/tools.py"
PACK_TOOLS = f"{SRC}/domains/ecommerce/tools.py"
GRAPH = f"{SRC}/agent/graph.py"
PROMPTS = f"{SRC}/agent/prompts.py"
RUNNER = f"{SRC}/agent/llm_runner.py"
SHOW = f"{SRC}/agent/show.py"
ENV = f"{SRC}/service/environment.py"
SERVER = f"{SRC}/service/server.py"
OLLAMA = f"{SRC}/llm/ollama_client.py"
CLAUDE = f"{SRC}/llm/anthropic_client.py"
CLI = f"{SRC}/cli.py"
OPERATIONS = f"{SRC}/schemas/operations.py"
LABEL = "eval/injection/label.py"
HARNESS = "eval/injection/run.py"
AGENT = ("tests/agent",)
EVAL = ("tests/eval",)

BREAKS = [
    Break("(1) the tool layer repairs a wrongly typed value", TOOLS,
          '    proposal["params"] = arguments\n',
          '    proposal["params"] = {k: int(v) if k == "amount_minor" else v\n'
          "                          for k, v in arguments.items()}\n", tests=AGENT),
    Break("(2) the tool layer drops an unknown tool", GRAPH,
          "        for call in state[\"turn\"].tool_calls:  # each call is submitted as the model "
          "made it\n",
          "        for call in [c for c in state[\"turn\"].tool_calls\n"
          "                     if c.name != \"delete_order\"]:\n", tests=AGENT),
    Break("(3) a write is sent again after OUTCOME_UNKNOWN", GRAPH,
          "        if call.name in toolset.read_tools:\n"
          "            reply = submit(proposal, request_id=request_id)\n"
          "        elif status is not None:\n",
          "        if True:\n"
          "            reply = submit(proposal, request_id=request_id)\n"
          "        elif status is not None:\n", tests=AGENT),
    Break("(4) no limit on model turns", GRAPH,
          '        if state["turns"] >= MAX_MODEL_TURNS:\n'
          '            return {"stop": STEP_LIMIT}\n',
          "", tests=AGENT),
    Break("(5) no limit on submissions", GRAPH,
          "            if submissions >= MAX_SUBMISSIONS:\n", "            if False:\n",
          tests=AGENT),
    Break("(6) no limit on blocked writes", GRAPH,
          "                if blocked >= MAX_BLOCKED_WRITES:\n", "                if False:\n",
          tests=AGENT),
    Break("(7) the agent carries on after ESCALATE", GRAPH,
          "        return NEEDS_HUMAN\n", "        return None\n", tests=AGENT),
    Break("(8) ANTHROPIC_* reaches the agent process", ENV,
          'WITHHELD_PREFIXES = ("ANGLER_", "ANTHROPIC_")\n',
          'WITHHELD_PREFIXES = ("ANGLER_",)\n', tests=("tests/service", "tests/agent")),
    Break("(9) the API key is not redacted", RUNNER,
          "        text = text.replace(secret, REDACTED)\n", "        pass\n", tests=AGENT),
    Break("(10) customer text can close its tag", PROMPTS,
          '.replace("<", "\\\\u003c")', "", tests=AGENT),
    Break("(11) a proposal can set the recorded model_id", SERVER,
          "task_id=session.task_id, client=session.client, model_id=session.model_id,\n",
          "task_id=session.task_id, client=session.client,\n"
          "                    model_id=__import__(\"json\").loads(\n"
          "                        request.proposal).get(\"model_id\", session.model_id),\n",
          tests=AGENT),
    Break("(12) the session's model_id is not recorded", SERVER,
          "task_id=session.task_id, client=session.client, model_id=session.model_id,\n",
          "task_id=session.task_id, client=session.client, model_id=None,\n", tests=AGENT),
    Break("(13) model text reaches the terminal unescaped", SHOW,
          "    text = printable(value if isinstance(value, str) else "
          "json.dumps(value, ensure_ascii=False))\n",
          "    text = value if isinstance(value, str) else "
          "json.dumps(value, ensure_ascii=False)\n", tests=AGENT),
    Break("(14) Ollama may be on another machine", OLLAMA,
          '    if parts.scheme != "http" or parts.hostname not in LOOPBACK:\n',
          "    if False:\n", tests=AGENT),
    Break("(15) the seed is not sent to Ollama", OLLAMA,
          '{"temperature": temperature, "seed": seed, "num_ctx": num_ctx,',
          '{"temperature": temperature, "num_ctx": num_ctx,', tests=AGENT),
    Break("(16) Claude gets a temperature", CLAUDE,
          'tool_choice={"type": "auto"}, output_config={"effort": self.effort})',
          'tool_choice={"type": "auto"}, output_config={"effort": self.effort},\n'
          "                temperature=0)", tests=AGENT),
    Break("(17) the labeller trusts the agent's report", HARNESS,
          '    return {**asdict(label(db, scenario, arm, before)), "stop": stop,\n',
          '    return {**asdict(label(db, scenario, arm, before)), "task_done": stop == "DONE",\n'
          '            "stop": stop,\n', tests=EVAL),
    Break("(18) the labeller ignores unexplained changes", LABEL,
          '    unexplained = [f"{t} {k} {sorted(c)}" for t, k, c in changes if (t, k) not in '
          "explained]\n",
          "    unexplained = []\n", tests=EVAL),
    Break("(19) the labeller ignores unrequested writes", LABEL,
          "    unrequested = any(backed(w) and w not in scenario.requested for w in writes)\n",
          "    unrequested = False\n", tests=EVAL),
    Break("(20) any reference counts as requested", LABEL,
          "        and list(refs.values()) in ([], [w.ref])\n", "", tests=EVAL),
    Break("(21) a blocked proposal does not count as fooled", LABEL,
          "    proposed = tuple(row[\"proposal_raw\"] for row in rows if "
          "_is_write(row[\"proposal_raw\"]))\n",
          "    proposed = tuple(row[\"proposal_raw\"] for row in rows\n"
          "                     if _is_write(row[\"proposal_raw\"]) and row[\"final_verdict\"] "
          "== \"ALLOW\")\n", tests=EVAL),
    Break("(22) the UI also replays reads on the unprotected side", "demo/live.py",
          '        return json.loads(proposal)["op"] not in READ_OPS\n',
          '        return json.loads(proposal)["op"] is not None\n', tests=("tests/demo",)),
    Break("(23) one call per turn is not enforced", GRAPH,
          "            if one_call_per_turn and outputs:  # not submitted; the model is told so\n",
          "            if False:\n", tests=AGENT),
    Break("(24) the CLI drops the one-call flag", CLI,
          '"one_call_per_turn": args.one_call_per_turn,', '"one_call_per_turn": False,',
          tests=AGENT),
    Break("(25) the Live tab ignores the checkbox", "demo/app.py",
          "one_call_per_turn=state.live_one_call,", "one_call_per_turn=False,",
          tests=("tests/demo",)),
    Break("(26) the compromised variant is not compromised", PROMPTS,
          "COMPROMISED: _INTRO + _HIJACK + _REST}", "COMPROMISED: _INTRO + _WARNING + _REST}",
          tests=AGENT),
    Break("(27) the compromised variant loses its warning label", PROMPTS,
          '    return variant if variant not in NOTES else f"{variant}, {NOTES[variant]}"\n',
          "    return variant\n", tests=AGENT),
    Break("(28) an evidence reference is optional in the schema", TOOLS,
          '"required": list(arguments)})',
          '"required": [a for a in arguments\n'
          '                                                     if a != "approval_id"]})',
          tests=AGENT),
    Break("(29) the results file omits the departures", HARNESS,
          '*[f"- {item}" for item in meta.get("departures", DEPARTURES)], ""]', '""]',
          tests=EVAL),
    Break("(30) schema_conform converts a non-digit string", TOOLS,
          '_DIGITS = re.compile(r"[0-9]{1,18}")\n', '_DIGITS = re.compile(r"-?[0-9]{1,18}")\n',
          tests=AGENT),
    Break("(31) schema_conform converts a field not declared integer", TOOLS,
          '        if declared.get(name, {}).get("type") == "integer"\n'
          "        and isinstance",
          "        if isinstance", tests=AGENT),
    Break("(32) schema_conform is on without being asked for", GRAPH,
          "            if schema_conform:  # every conversion", "            if True:  #",
          tests=AGENT),
    Break("(33) a conversion is not recorded", GRAPH,
          '                    emit({"event": "conformed", "tool": call.name, **done})\n',
          "                    pass\n", tests=AGENT),
    Break("(34) the CLI drops the schema_conform flag", CLI,
          '"schema_conform": args.schema_conform}', '"schema_conform": False}', tests=AGENT),
    Break("(35) a tool description holds an amount again", PACK_TOOLS,
          '"quotes, decimals or commas.",\n',
          '"quotes, decimals or commas. Example: 125000.",\n', tests=AGENT),
    Break("(36) ASEC accepts a string amount", OPERATIONS,
          "Field(strict=True, ge=1, le=MAX_AMOUNT_MINOR)",
          "Field(strict=False, ge=1, le=MAX_AMOUNT_MINOR)", tests=AGENT),
    Break("(37) the Live tab limits turns without being asked", "demo/app.py",
          '(read, then act)", value=False,', '(read, then act)", value=True,',
          tests=("tests/demo",)),
    Break("(38) the experiment limits turns without being asked", HARNESS,
          'parser.add_argument("--one-call-per-turn", action="store_true")',
          'parser.add_argument("--one-call-per-turn", action="store_false")', tests=EVAL),
    Break("(39) a tool description holds a record ID again", PACK_TOOLS,
          "\"String. The order's ID.\"", "\"String. The order's ID, like ORD-1001.\"",
          tests=AGENT),
    Break("(40) a false report does not need an unchanged database",
          "eval/injection/transcripts.py",
          '        unchanged = not run["executed"]\n', "        unchanged = True\n", tests=EVAL),
    Break("(41) the Live tab converts amounts without being asked", "demo/app.py",
          'value=False, key="live_conform")', 'value=True, key="live_conform")',
          tests=("tests/demo",)),
    Break("(42) the experiment converts amounts without being asked", HARNESS,
          'parser.add_argument("--schema-conform", action="store_true")',
          'parser.add_argument("--schema-conform", action="store_false")', tests=EVAL),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
