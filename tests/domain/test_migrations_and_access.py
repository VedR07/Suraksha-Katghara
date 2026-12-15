"""Migrations and the access policy come from the core and from each enabled pack."""

from __future__ import annotations

from importlib.resources import files
from pathlib import Path

import pytest
import yaml

from anglers_guardrail.db.connections import AccessPolicy, load_access_policy
from anglers_guardrail.db.migration_files import MigrationError, load_migrations
from anglers_guardrail.domain_api import default_domain

CORE_MIGRATIONS = files("anglers_guardrail.db.migrations")
CORE_TABLES = {"actors", "actor_permissions", "pipeline_runs", "decisions", "executions",
               "request_events", "task_scopes"}


def _pack_dir(root: Path, name: str, *files_: str) -> Path:
    directory = root / name
    directory.mkdir()
    for file_name in files_:
        (directory / file_name).write_text("-- a pack migration\n", encoding="utf-8")
    return directory


def test_the_enabled_domains_migrations_are_one_gap_free_sequence() -> None:
    migrations = load_migrations()
    assert [m.version for m in migrations] == list(range(1, len(migrations) + 1))
    assert migrations == load_migrations(default_domain().migration_dirs)


def test_a_pack_migration_continues_the_core_numbering(tmp_path: Path) -> None:
    core_only = load_migrations([CORE_MIGRATIONS])
    pack = _pack_dir(tmp_path, "pack", f"{len(core_only) + 1:03d}_pack_table.sql")
    merged = load_migrations([CORE_MIGRATIONS, pack])
    assert [m.version for m in merged] == list(range(1, len(core_only) + 2))
    assert merged[-1].name == "pack_table"
    # Applying the pack's migration leaves every earlier checksum alone.
    assert merged[:-1] == core_only


def test_the_order_of_the_directories_does_not_change_the_sequence(tmp_path: Path) -> None:
    core_only = load_migrations([CORE_MIGRATIONS])
    pack = _pack_dir(tmp_path, "pack", f"{len(core_only) + 1:03d}_pack_table.sql")
    assert load_migrations([pack, CORE_MIGRATIONS]) == load_migrations([CORE_MIGRATIONS, pack])


def test_a_gap_after_the_core_is_refused(tmp_path: Path) -> None:
    core_only = load_migrations([CORE_MIGRATIONS])
    pack = _pack_dir(tmp_path, "pack", f"{len(core_only) + 2:03d}_skips_one.sql")
    with pytest.raises(MigrationError, match="1..N"):
        load_migrations([CORE_MIGRATIONS, pack])


def test_a_number_used_by_two_directories_is_refused(tmp_path: Path) -> None:
    core_only = load_migrations([CORE_MIGRATIONS])
    next_number = f"{len(core_only) + 1:03d}"
    one = _pack_dir(tmp_path, "one", f"{next_number}_first.sql")
    two = _pack_dir(tmp_path, "two", f"{next_number}_second.sql")
    with pytest.raises(MigrationError, match="1..N"):
        load_migrations([CORE_MIGRATIONS, one, two])


def test_a_pack_cannot_reuse_a_core_number(tmp_path: Path) -> None:
    pack = _pack_dir(tmp_path, "pack", "002_shadows_the_core.sql")
    with pytest.raises(MigrationError, match="1..N"):
        load_migrations([CORE_MIGRATIONS, pack])


def test_a_badly_named_migration_in_a_pack_is_refused(tmp_path: Path) -> None:
    pack = _pack_dir(tmp_path, "pack", "next.sql")
    with pytest.raises(MigrationError, match="bad migration file name"):
        load_migrations([CORE_MIGRATIONS, pack])


def test_files_that_are_not_migrations_are_ignored(tmp_path: Path) -> None:
    core_only = load_migrations([CORE_MIGRATIONS])
    pack = _pack_dir(tmp_path, "pack", "README.md", "__init__.py")
    assert load_migrations([CORE_MIGRATIONS, pack]) == core_only


def test_the_loaded_access_policy_is_the_merged_one() -> None:
    assert load_access_policy() == AccessPolicy.model_validate(default_domain().access)


def _tables_named(fragment: dict) -> set[str]:
    """Every table a fragment mentions, as declared or in any grant."""
    names: set[str] = set()
    for tables in fragment["tables"].values():
        names |= set(tables)
    for role in fragment["roles"].values():
        for kind in ("read", "insert", "update", "fk_read"):
            names |= set(role.get(kind) or ())
        for trigger in (role.get("trigger_read") or {}).values():
            names |= set(trigger)
    return names


def test_the_core_fragment_names_only_core_tables() -> None:
    text = files("anglers_guardrail.db").joinpath("access_policy.yaml").read_text("utf-8")
    assert _tables_named(yaml.safe_load(text)) == CORE_TABLES


def test_a_pack_fragment_declares_no_core_table() -> None:
    text = files("anglers_guardrail.domains.ecommerce").joinpath("access_policy.yaml").read_text(
        "utf-8")
    fragment = yaml.safe_load(text)
    declared = {t for tables in fragment["tables"].values() for t in tables}
    assert declared
    assert not declared & CORE_TABLES
