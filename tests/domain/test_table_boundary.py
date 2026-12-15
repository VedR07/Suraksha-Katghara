"""The core names none of a pack's tables.

The import boundary stops core code from importing a pack; this stops it from reaching a pack's
data by name. A core module may not hold a string that is a pack table's name, or SQL that reads
or writes one. The tables are read from the pack itself, so a new table is covered when it is
declared.

This is a scan for the usual ways a table name gets into code, not a proof: it does not see a name
assembled at run time, and the core migrations 001-003, which create the pack's tables too, are SQL
files outside it (docs/plan.md, M7.6). No module is allowed an exception: none needed one.
"""

from __future__ import annotations

import ast
import re

import pytest
from test_import_boundary import PACKAGE, core_files

from anglers_guardrail.domains.ecommerce import PACK


def pack_tables() -> set[str]:
    return {table for kind in PACK.access["tables"].values() for table in kind}


def tables_named(source: str, tables: set[str]) -> list[str]:
    """The pack tables a module's string literals name: a literal that is exactly a table name,
    or text with an SQL clause word directly before one (FROM, JOIN, INTO, UPDATE, TABLE)."""
    clause = re.compile(r"\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+(\w+)", re.IGNORECASE)
    hits: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
            continue
        if node.value in tables:
            hits.append(node.value)
        hits += [t for t in clause.findall(node.value) if t in tables]
    return sorted(set(hits))


def test_the_pack_declares_tables_to_look_for() -> None:
    assert {"orders", "refunds", "approvals"} <= pack_tables()


@pytest.mark.parametrize("path", core_files(), ids=lambda p: p.relative_to(PACKAGE).as_posix())
def test_a_core_module_names_no_pack_table(path) -> None:
    assert tables_named(path.read_text("utf-8"), pack_tables()) == []


@pytest.mark.parametrize("source", [
    'conn.execute("SELECT id FROM refunds WHERE id = ?")',
    'conn.execute("update orders set version = version + 1")',
    'conn.execute("INSERT INTO customer_address_history VALUES (1)")',
    'conn.execute("""\nSELECT 1\n  FROM decisions d\n  JOIN approvals a ON a.id = d.id""")',
    'TABLE = "orders"',
    'TABLES = ("customers", "orders")',
])
def test_a_pack_table_in_core_code_is_detected(source) -> None:
    assert tables_named(source, pack_tables())


@pytest.mark.parametrize("source", [
    '"Free text written by customers is only returned in untrusted_content."',
    'conn.execute("SELECT decision_id FROM decisions")',
    'conn.execute("INSERT INTO request_events VALUES (1)")',
    'orders = []  # no string at all',
    'NAME = "orders_total"',
])
def test_core_tables_and_ordinary_words_are_not_flagged(source) -> None:
    assert tables_named(source, pack_tables()) == []
