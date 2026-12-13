"""Import boundaries of the verification core: predicates and schemas are pure."""

from __future__ import annotations

import ast
from pathlib import Path

import anglers_guardrail

SRC = Path(anglers_guardrail.__file__).parent
FORBIDDEN_FOR_PURE = ("sqlite3", "anglers_guardrail.db", "anglers_guardrail.llm",
                      "anglers_guardrail.agent", "anglers_guardrail.service",
                      "anglers_guardrail.controller", "anglers_guardrail.evidence",
                      "random", "os", "subprocess", "socket", "time")
PURE_MODULES = ["asec/engine.py", "asec/predicates.py", "schemas/decisions.py",
                "schemas/evidence.py", "schemas/operations.py", "schemas/proposal.py"]


def imports(rel: str) -> set[str]:
    tree = ast.parse((SRC / rel).read_text("utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_predicates_and_schemas_are_pure() -> None:
    offenders = {
        rel: sorted(n for n in imports(rel)
                    if any(n == f or n.startswith(f + ".") for f in FORBIDDEN_FOR_PURE))
        for rel in PURE_MODULES
    }
    assert {k: v for k, v in offenders.items() if v} == {}


def test_asec_never_imports_the_untrusted_side() -> None:
    for path in (SRC / "asec").glob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        bad = [n for n in imports(rel)
               if n.startswith(("anglers_guardrail.llm", "anglers_guardrail.agent"))]
        assert bad == [], rel


def test_contract_loader_uses_no_database_connection() -> None:
    # It reads the schema catalog (data) and the access policy; never a connection factory.
    tree = ast.parse((SRC / "asec/contracts.py").read_text("utf-8"))
    names = {a.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
             for a in node.names}
    assert not any(n.endswith("_conn") or n == "open_connection" for n in names)
