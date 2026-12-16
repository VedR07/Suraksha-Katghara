"""M8 only adds to what M7.6 pinned. domain_snapshot_m76.json is the snapshot taken before the pack
refactor; every contract, operation, predicate, invariant, result, migration and policy entry in it
must still be there and unchanged. What is allowed to grow is a set (a table, a column, a list of
names), never to lose a member or change one.

The e-commerce pack did change in M8 (the two reversal operations, the reversal tables, and
two columns on the address tables) and a second pack was added; none of that touches the old
contracts' text, hashes or obligations."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import snapshot  # noqa: E402

OLD = json.loads(Path(__file__).with_name("domain_snapshot_m76.json").read_text("utf-8"))
NEW = json.loads(snapshot.render())


def grows(new: object, old: object, path: str = "") -> list[str]:
    """What `old` has that `new` lacks or changed. Lists of names may gain members; every other
    value, and every key present before, must be the same."""
    if isinstance(old, dict):
        if not isinstance(new, dict):
            return [path]
        bad: list[str] = []
        for key, value in old.items():
            if key not in new:
                bad.append(f"{path}/{key} (gone)")
            else:
                bad += grows(new[key], value, f"{path}/{key}")
        return bad
    if isinstance(old, list) and all(isinstance(v, str) for v in old) and isinstance(new, list):
        return [f"{path}: lost {m}" for m in old if m not in new]
    return [] if new == old else [f"{path}: changed"]


def test_every_old_contract_is_byte_for_byte_the_same() -> None:
    assert OLD["contracts"] and NEW["contracts"].keys() > OLD["contracts"].keys()
    for op, contract in OLD["contracts"].items():
        assert NEW["contracts"][op] == contract, op
    assert NEW["contract_errors"] == OLD["contract_errors"] == {}


def test_the_old_operations_results_executors_and_tools_are_unchanged() -> None:
    for section in ("operations", "executors"):
        for op, value in OLD[section].items():
            assert NEW[section][op] == value, (section, op)
    for section in ("results", "readers", "read_tools"):
        assert set(OLD[section]) <= set(NEW[section]), section
    assert NEW["tools"] == OLD["tools"]  # the agent's toolset: no new tool in M8
    assert NEW["messages"] == OLD["messages"]


def test_the_old_risk_policy_entries_are_unchanged() -> None:
    for op, entry in OLD["risk_policy"]["entries"].items():
        assert NEW["risk_policy"]["entries"][op] == entry, op


def test_the_old_migrations_are_unchanged_and_new_ones_come_after() -> None:
    assert NEW["migrations"][:len(OLD["migrations"])] == OLD["migrations"]
    assert [m[0] for m in NEW["migrations"]] == list(range(1, len(NEW["migrations"]) + 1))


def test_old_predicates_are_unchanged_except_for_the_single_use_table_list() -> None:
    def without_tables(spec: dict) -> dict:
        args = [{k: v for k, v in a.items() if k != "record_tables"} for a in spec["args"]]
        return {**spec, "args": args}

    for name, spec in OLD["predicates"].items():
        assert without_tables(NEW["predicates"][name]) == without_tables(spec), name
    # the one place the list is read: the single-use record arguments name every single-use table
    assert set(NEW["consumable_tables"]) >= set(OLD["consumable_tables"])


def test_old_invariants_are_unchanged_and_only_new_ones_were_added() -> None:
    for name, sql in OLD["invariants"]["sql"].items():
        if name == "CONSUMED_WITHOUT_ALLOW":
            continue  # generated from the declared single-use tables, which grew
        assert NEW["invariants"]["sql"][name] == sql, name
    assert set(OLD["invariants"]["checks"]) <= set(NEW["invariants"]["checks"])


def test_nothing_was_removed_from_the_schema() -> None:
    for table, columns in OLD["catalog"].items():
        for column, info in columns.items():
            assert NEW["catalog"][table][column] == info, (table, column)


@pytest.mark.parametrize("section", ["trust", "access_policy", "tables_with_operation_column"])
def test_nothing_was_removed_from_the_trust_registry_or_access_policy(section) -> None:
    assert grows(NEW[section], OLD[section]) == [], section
