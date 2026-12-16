"""Credential and test-seam boundaries for M4a."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import re
from pathlib import Path

import anglers_guardrail
from anglers_guardrail.controller import controller, executors, recheck
from anglers_guardrail.evidence import resolver

SRC = Path(anglers_guardrail.__file__).parent


def imported_names(rel: str) -> set[str]:
    tree = ast.parse((SRC / rel).read_text("utf-8"))
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module)
            out.update(f"{node.module}.{a.name}" for a in node.names)
        elif isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
    return out


def test_only_the_controller_holds_the_write_credential() -> None:
    users = sorted(p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py")
                   if re.search(r"\bcontroller_conn\b", p.read_text("utf-8")))
    assert users == ["controller/controller.py", "db/connections.py"]


def test_decision_logic_opens_no_connections() -> None:
    for rel in ("router/router.py", "risk/assessor.py", "controller/executors.py",
                "controller/recheck.py", "asec/engine.py", "audit/replay.py"):
        bad = {n for n in imported_names(rel)
               if n.endswith("_conn") or n == "anglers_guardrail.db.migrate"}
        assert bad == set(), rel


def test_replay_never_writes_or_reads_the_clock() -> None:
    names = imported_names("audit/replay.py")
    assert not any("writer" in n or n.endswith(("SystemClock", "controller_conn")) for n in names)
    assert "anglers_guardrail.controller.controller" not in names


def test_checkpoint_seam_is_test_only() -> None:
    offenders = [p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py")
                 if p != SRC / "controller" / "controller.py"
                 and re.search(r"\b_checkpoint\b", p.read_text("utf-8"))]
    assert offenders == []
    assert list(inspect.signature(controller._checkpoint).parameters) == ["stage"]
    assert list(inspect.signature(controller.commit_allow).parameters) == [
        "db_path", "contract", "proposal", "actor_id", "task_id", "decision_id", "verified",
        "clock",
        "make_decision", "busy_timeout_s"]


def test_controller_modules_have_no_switchable_state() -> None:
    for module in (controller, executors, recheck, resolver):
        for name, value in vars(module).items():
            if name.startswith("__"):
                continue
            assert value is not None, (module.__name__, name)
            assert not isinstance(value, list | dict | set | bytearray), (module.__name__, name)


def test_read_evidence_signature_is_fixed() -> None:
    assert list(inspect.signature(resolver.read_evidence).parameters) == [
        "conn", "contract", "proposal", "actor_id", "task_id"]


def test_pipeline_takes_identity_only_from_its_caller() -> None:
    from anglers_guardrail.pipeline import Pipeline

    params = inspect.signature(Pipeline.submit).parameters
    assert params["actor_id"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["task_id"].kind is inspect.Parameter.KEYWORD_ONLY
    source = inspect.getsource(Pipeline.submit)
    assert "json.loads" not in source and "raw[" not in source


def test_settings_unchanged() -> None:
    from anglers_guardrail.config import Settings

    assert {f.name for f in dataclasses.fields(Settings)} == {
        "db_path", "busy_timeout_s", "hash_chain_enabled"}
