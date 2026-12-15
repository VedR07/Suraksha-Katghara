"""A core rules version is frozen once a decision can name it. tests/golden/core_rules_versions.json
holds a fingerprint of every version (tests/golden/rules_snapshot.py); the current code must
reproduce each entry exactly. Editing a rule in place changes an entry and fails this test: the
change belongs in a new version, with a new entry, and the old entries stay as they are.

The entries for versions 1 and 2 were additionally checked against the code at commit 9d0cdb8,
the code that made the stored M7.6 (version 1) and M7.7 live-run (version 2) decisions: the
structure and every vector that code can run are identical.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import rules_snapshot  # noqa: E402

from anglers_guardrail.core_rules import CURRENT_CORE_RULES_VERSION, check_version  # noqa: E402

pytestmark = pytest.mark.real_scope

COMMITTED = json.loads(rules_snapshot.GOLDEN.read_text(encoding="utf-8"))
CURRENT = json.loads(rules_snapshot.render())


def test_there_is_an_entry_for_every_version_and_no_other() -> None:
    assert sorted(COMMITTED, key=int) == [str(v) for v in range(1, CURRENT_CORE_RULES_VERSION + 1)]
    for v in range(1, CURRENT_CORE_RULES_VERSION + 1):
        assert check_version(v) == v


@pytest.mark.parametrize("version", sorted(COMMITTED, key=int))
@pytest.mark.parametrize("part", ["structure", "vectors"])
def test_a_version_is_unchanged(version, part) -> None:
    assert CURRENT[version][part] == COMMITTED[version][part], (
        f"core rules version {version} changed ({part}). A released version is frozen: put the"
        " change in a new version instead of editing this one.")


def test_the_rendered_text_is_byte_identical() -> None:
    assert rules_snapshot.render() == rules_snapshot.GOLDEN.read_text(encoding="utf-8")


def test_each_version_adds_only_what_its_comment_says() -> None:
    """1 has no scope rules; 2 adds four obligations; 3 adds a fifth. Nothing else differs."""
    def names(v: str) -> list[str]:
        return [o[0] for o in COMMITTED[v]["structure"]["issue_refund"]["obligations"]]

    assert not [n for n in names("1") if n.startswith("task_scope")]
    two = [n for n in names("2") if n.startswith("task_scope")]
    three = [n for n in names("3") if n.startswith("task_scope")]
    assert len(two) == 4 and three == [*two, "task_scope_ref"]
    assert [n for n in names("2") if not n.startswith("task_scope")] == names("1")
    assert [n for n in names("3") if not n.startswith("task_scope")] == names("1")
    # The contract files are the same in every version: their hashes never move.
    hashes = {v: COMMITTED[v]["structure"]["issue_refund"]["contract_hash"] for v in COMMITTED
              if COMMITTED[v]["structure"]}
    assert len(set(hashes.values())) == 1
