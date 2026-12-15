"""The core imports no domain code. Packs and the composition root are the only way in.

Core means every module under src/anglers_guardrail except the packs (domains/), the composition
root (bootstrap.py) and the CLI, which is an application. The one core function that may reach the
composition root is domain_api.default_domain, and only by a deferred import.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[2] / "src" / "anglers_guardrail"
FORBIDDEN = ("anglers_guardrail.domains", "anglers_guardrail.bootstrap")
APPLICATIONS = {"bootstrap.py", "cli.py"}


def core_files() -> list[Path]:
    return sorted(p for p in PACKAGE.rglob("*.py")
                  if "domains" not in p.relative_to(PACKAGE).parts
                  and p.relative_to(PACKAGE).as_posix() not in APPLICATIONS)


def reaches_a_pack(source: str, *, allow_bootstrap: bool = False) -> list[str]:
    """Every way `source` could name a pack or the composition root: an import, a
    from-import (including `from anglers_guardrail import domains`), or a string that
    names one (importlib, __import__)."""
    hits: list[str] = []
    forbidden = FORBIDDEN[:1] if allow_bootstrap else FORBIDDEN
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            names = [base, *(f"{base}.{a.name}" for a in node.names)]
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            names = [node.value]
        else:
            continue
        hits += [n for n in names if any(n == f or n.startswith(f + ".") for f in forbidden)]
    return hits


@pytest.mark.parametrize("path", core_files(), ids=lambda p: p.relative_to(PACKAGE).as_posix())
def test_a_core_module_imports_no_pack(path) -> None:
    allow = path.name == "domain_api.py"
    assert reaches_a_pack(path.read_text("utf-8"), allow_bootstrap=allow) == []


def test_the_core_is_not_empty() -> None:
    assert len(core_files()) > 30
    assert "asec/engine.py" in {p.relative_to(PACKAGE).as_posix() for p in core_files()}


@pytest.mark.parametrize("source", [
    "import anglers_guardrail.domains.ecommerce",
    "from anglers_guardrail.domains.ecommerce import PACK",
    "from anglers_guardrail.domains import ecommerce",
    "from anglers_guardrail import domains",
    "import anglers_guardrail.bootstrap",
    "from anglers_guardrail.bootstrap import ENABLED",
    "def f():\n    import importlib\n    importlib.import_module('anglers_guardrail.domains.x')",
    "__import__('anglers_guardrail.domains.ecommerce')",
])
def test_every_way_of_reaching_a_pack_is_detected(source) -> None:
    assert reaches_a_pack(source)


@pytest.mark.parametrize("source", [
    "from anglers_guardrail.domain_api import default_domain",
    "from anglers_guardrail.asec import engine",
    "import anglers_guardrail.domain_apis",
])
def test_ordinary_imports_are_not_flagged(source) -> None:
    assert reaches_a_pack(source) == []


def test_only_domain_api_may_reach_bootstrap_and_not_the_packs() -> None:
    assert reaches_a_pack("from anglers_guardrail.bootstrap import f", allow_bootstrap=True) == []
    assert reaches_a_pack("import anglers_guardrail.domains.x", allow_bootstrap=True)
