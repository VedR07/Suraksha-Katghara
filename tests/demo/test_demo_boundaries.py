"""What each part of the demo may import: the UI holds no write connection and no decision
logic, the baseline is independent of the package, and the package ignores both."""

import ast
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
UI = ["__init__", "app", "live", "money", "scenarios", "session", "views"]
FORBIDDEN_IN_UI = (
    "sqlite3", "anglers_guardrail.pipeline", "anglers_guardrail.controller",
    "anglers_guardrail.service.server", "anglers_guardrail.router", "anglers_guardrail.asec",
    "anglers_guardrail.db.migrate", "anglers_guardrail.db.setup", "anglers_guardrail.domains",
    "demo.launch", "demo.reset",
    "anglers_guardrail.llm", "anglers_guardrail.service.launcher")


def _imports(path):
    """(module, name) for every import; name is None for a plain `import module`."""
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from ((alias.name, None) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            yield from ((node.module or "", alias.name) for alias in node.names)


def _under(module, prefix):
    return module == prefix or module.startswith(prefix + ".")


@pytest.mark.parametrize("name", UI)
def test_ui_modules_import_no_writer_and_no_decision_logic(name):
    for module, imported in _imports(ROOT / "demo" / f"{name}.py"):
        full = module if imported is None else f"{module}.{imported}"
        assert not any(_under(full, bad) or _under(module, bad) for bad in FORBIDDEN_IN_UI), full
        if _under(module, "anglers_guardrail.db"):
            assert (module, imported) == ("anglers_guardrail.db.connections",
                                          "integrity_read_conn"), full


def _loaded_after(statement):
    code = f"import sys\n{statement}\nprint('\\n'.join(sys.modules))"
    out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True,  # noqa: S603
                         text=True, check=True)
    return set(out.stdout.split())


def test_importing_the_ui_loads_no_pipeline_or_controller():
    loaded = _loaded_after("import demo.session, demo.views, demo.scenarios, demo.money, "
                           "demo.live, anglers_guardrail.agent.show")
    assert "anglers_guardrail.service.client" in loaded  # the check can see imports
    for module in loaded:
        assert not any(_under(module, bad) for bad in FORBIDDEN_IN_UI if bad != "sqlite3"), module


def test_the_runtime_package_imports_neither_demo_nor_eval():
    for path in (ROOT / "src").rglob("*.py"):
        for module, _ in _imports(path):
            assert not _under(module, "demo") and not _under(module, "eval"), (path, module)


def test_the_baseline_is_independent():
    for path in (ROOT / "eval" / "baselines").glob("*.py"):
        for module, _ in _imports(path):
            assert not _under(module, "anglers_guardrail") and not _under(module, "demo"), module
    loaded = _loaded_after("import eval.baselines.unprotected")
    assert "eval.baselines.unprotected" in loaded
    assert not any(_under(m, "anglers_guardrail") or _under(m, "demo") for m in loaded)
