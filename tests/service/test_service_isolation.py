"""The agent process is given no database path, handle or credential, and never loads the
database side. (It runs as the same OS user, so this is not containment of hostile code: see
docs/security-model.md.)"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest
from pipeline_support import refund

import anglers_guardrail
from anglers_guardrail.agent.runner import printable
from anglers_guardrail.service.launcher import AGENT_COMMAND, child_environment, run_agent
from scope_support import broad_scope

SRC = Path(anglers_guardrail.__file__).parent
PROBE = Path(__file__).with_name("agent_probe.py")

FORBIDDEN_MODULES = ("sqlite3", "_sqlite3", "anglers_guardrail.db",
                     "anglers_guardrail.evidence", "anglers_guardrail.controller",
                     "anglers_guardrail.audit", "anglers_guardrail.pipeline",
                     "anglers_guardrail.asec", "anglers_guardrail.risk",
                     "anglers_guardrail.router", "anglers_guardrail.config",
                     "anglers_guardrail.cli", "anglers_guardrail.service.server",
                     "anglers_guardrail.service.launcher")


def probe(service, monkeypatch, db) -> dict:
    monkeypatch.setenv("ANGLER_DB_PATH", str(db))
    monkeypatch.setenv("ANGLER_HASH_CHAIN", "0")
    run = run_agent(service, actor_id="ACT-1001", task_id="t1",
                    proposals=[refund(), refund()], scope=broad_scope(),
                    command=(sys.executable, "-I", str(PROBE)))
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def test_agent_process_after_a_full_round_trip(service, monkeypatch, db) -> None:
    seen = probe(service, monkeypatch, db)
    assert '"verdict": "ALLOW"' in seen["output"] and "ALREADY_USED" in seen["output"]
    loaded = [m for m in seen["modules"]
              if any(m == f or m.startswith(f + ".") for f in FORBIDDEN_MODULES)]
    assert loaded == []
    assert seen["isolated"] == 1


def test_agent_process_is_given_no_database_location(service, monkeypatch, db) -> None:
    seen = probe(service, monkeypatch, db)
    given = json.dumps([seen["stdin"], seen["argv"], seen["env"], seen["cwd"], seen["files"],
                        seen["output"]]).lower()
    for secret in (str(db), db.name, db.parent.name):
        assert json.dumps(secret)[1:-1].lower() not in given, secret
    assert [k for k in seen["env"] if k.upper().startswith("ANGLER_")] == []
    assert seen["files"] == []
    # The session key travels on stdin only.
    key = json.loads(seen["stdin"].split("\n")[0])["key"]
    assert key not in json.dumps([seen["argv"], seen["env"]])


def test_child_environment_drops_every_angler_variable(monkeypatch) -> None:
    monkeypatch.setenv("ANGLER_DB_PATH", "x")
    monkeypatch.setenv("ANGLER_ANYTHING", "y")
    env = child_environment()
    assert [k for k in env if k.upper().startswith("ANGLER_")] == []
    assert AGENT_COMMAND[1] == "-I"


def imports(rel: str) -> set[str]:
    tree = ast.parse((SRC / rel).read_text("utf-8"))
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
            out.update(f"{node.module}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
    return out


UNTRUSTED = sorted(path.relative_to(SRC).as_posix()
                   for package in ("agent", "llm") for path in (SRC / package).glob("*.py"))


@pytest.mark.parametrize("rel", [*UNTRUSTED, "service/client.py", "service/protocol.py",
                                 "service/__init__.py"])
def test_agent_side_imports_only_the_protocol(rel) -> None:
    """The untrusted side is the agent and llm packages plus the service client and protocol:
    they may import each other and nothing else of this project."""
    packages = ("anglers_guardrail.agent", "anglers_guardrail.llm",
                "anglers_guardrail.service.client", "anglers_guardrail.service.protocol")
    bad = {n for n in imports(rel)
           if n == "sqlite3" or (n.startswith("anglers_guardrail")
                                 and n != "anglers_guardrail.service"
                                 and not (n in packages
                                          or n.startswith(tuple(a + "." for a in packages))))}
    assert bad == set()


def test_llm_agent_process_loads_no_database_side_module() -> None:
    code = ("import sys, json; import anglers_guardrail.agent.llm_runner as r;"
            "r.build_client({'llm': 'scripted', 'script': []}, []);"
            "print(json.dumps(sorted(sys.modules)))")
    out = subprocess.run([sys.executable, "-I", "-c", code],  # noqa: S603 - fixed code
                         capture_output=True, text=True,
                         check=True)
    loaded = [m for m in json.loads(out.stdout)
              if any(m == f or m.startswith(f + ".") for f in FORBIDDEN_MODULES)]
    assert loaded == []


def test_child_environment_drops_every_anthropic_variable(monkeypatch) -> None:
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_LOG", "anthropic_auth_token"):
        monkeypatch.setenv(name, "x")
    assert [k for k in child_environment() if k.upper().startswith("ANTHROPIC_")] == []


def test_runner_escapes_invisible_characters_before_printing() -> None:
    hidden = "\x1b[2J \x7f \x9b ‮ ​ \U000e0041"
    shown = printable(json.dumps({"text": hidden + " ₹"}, ensure_ascii=False))
    assert not any(ch in shown for ch in "\x1b\x7f\x9b‮​\U000e0041")
    assert "₹" in shown
    assert json.loads(shown) == {"text": hidden + " ₹"}  # still the same JSON value
