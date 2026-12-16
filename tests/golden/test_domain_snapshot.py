"""Nothing a domain pack contributes changes unnoticed. The snapshot was generated from the
enabled packs at M8 by tests/golden/snapshot.py (the M7.6 baseline, from before the pack
refactor, is domain_snapshot_m76.json; see test_m8_only_adds.py); the current code must
reproduce it exactly: contract hashes and bodies, risk and access policy, operation schemas, the
database schema, the trust registry, predicates, invariants, executors, readers, tools and migration
checksums."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
import snapshot  # noqa: E402

COMMITTED = json.loads(snapshot.SNAPSHOT.read_text(encoding="utf-8"))
CURRENT = json.loads(snapshot.render())


def test_the_snapshot_has_every_section() -> None:
    assert sorted(COMMITTED) == sorted(CURRENT)
    assert all(COMMITTED[k] not in ({}, [], None) or k == "contract_errors" for k in COMMITTED)


@pytest.mark.parametrize("section", sorted(COMMITTED))
def test_a_section_is_unchanged(section) -> None:
    assert CURRENT[section] == COMMITTED[section]


def test_the_rendered_text_is_byte_identical() -> None:
    assert snapshot.render() == snapshot.SNAPSHOT.read_text(encoding="utf-8")
