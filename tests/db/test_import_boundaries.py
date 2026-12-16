"""Static import boundaries for database credentials."""

from __future__ import annotations

import ast
from pathlib import Path

import anglers_guardrail

SRC = Path(anglers_guardrail.__file__).parent

# Only these modules may touch the unrestricted migration connection.
MIGRATION_ALLOWED = {"db/migrate.py", "db/setup.py", "domains/ecommerce/seed.py",
                     "domains/trading/seed.py"}
# Only these modules may open SQLite connections directly.
SQLITE_CONNECT_ALLOWED = {"db/migrate.py", "db/connections.py"}
# The untrusted side must not import the database package at all.
NO_DB_PACKAGES = ("agent", "llm")


def _modules():
    for path in SRC.rglob("*.py"):
        rel = path.relative_to(SRC).as_posix()
        yield rel, ast.parse(path.read_text("utf-8"))


def _imports(tree) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{a.name}" for a in node.names)
    return names


def test_migration_conn_used_only_by_setup_modules() -> None:
    offenders = []
    for rel, tree in _modules():
        imports = _imports(tree)
        uses = any(n.startswith("anglers_guardrail.db.migrate") for n in imports) or any(
            isinstance(n, ast.Name) and n.id == "migration_conn" for n in ast.walk(tree)
        )
        if uses and rel not in MIGRATION_ALLOWED:
            offenders.append(rel)
    assert offenders == []


def test_sqlite_connect_only_in_factories() -> None:
    offenders = []
    for rel, tree in _modules():
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute) and node.attr == "connect"
                    and isinstance(node.value, ast.Name) and node.value.id == "sqlite3"
                    and rel not in SQLITE_CONNECT_ALLOWED):
                offenders.append(rel)
    assert offenders == []


def test_untrusted_side_never_imports_db() -> None:
    offenders = []
    for rel, tree in _modules():
        in_untrusted = rel.split("/")[0] in NO_DB_PACKAGES
        if in_untrusted and any(
            n.startswith(("anglers_guardrail.db", "sqlite3")) for n in _imports(tree)
        ):
            offenders.append(rel)
    assert offenders == []
