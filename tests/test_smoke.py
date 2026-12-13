"""M0 smoke test: the package and every skeleton module import cleanly."""

import importlib
import pkgutil

import anglers_guardrail


def test_package_has_version() -> None:
    assert anglers_guardrail.__version__ == "0.0.0"


def test_every_module_imports() -> None:
    names = [
        m.name
        for m in pkgutil.walk_packages(anglers_guardrail.__path__, prefix="anglers_guardrail.")
    ]
    assert names, "no modules discovered"
    for name in names:
        importlib.import_module(name)
