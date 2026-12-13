"""The schema catalog used by the contract loader matches a real migrated database."""

from __future__ import annotations

from anglers_guardrail.db.connections import schema_catalog


def test_catalog_matches_the_migrated_database(raw) -> None:
    catalog = schema_catalog()
    tables = {r[0] for r in raw.execute(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
        "AND name <> 'schema_migrations'")}
    assert set(catalog.tables) == tables
    for table in tables:
        cols = {r[1]: (r[2].upper(), bool(r[3]), bool(r[5]))
                for r in raw.execute(f"PRAGMA table_info({table})")}
        got = {c.name: (c.type, c.not_null, c.primary_key)
               for c in catalog.tables[table].values()}
        assert got == cols, table


def test_catalog_is_cached_data_only() -> None:
    assert schema_catalog() is schema_catalog()
    assert schema_catalog().column("approvals", "max_amount_minor").type == "INTEGER"
    assert schema_catalog().column("approvals", "nope") is None
