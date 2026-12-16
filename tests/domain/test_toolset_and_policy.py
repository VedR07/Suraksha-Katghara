"""The tool set handed to the untrusted agent as data, and several packs' risk policies."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from anglers_guardrail.agent.tools import ToolSet
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.domains.ecommerce.tools import READ_TOOLS, SHAPES, TOOLS, TOOLSET
from anglers_guardrail.risk.assessor import (
    PolicyError,
    RiskPolicy,
    combine_policies,
    load_policy,
    parse_policy,
)

POLICY = Path(__file__).parents[2] / "src/anglers_guardrail/domains/ecommerce/risk_policy.yaml"


def test_the_domain_toolset_is_exactly_the_packs_tools() -> None:
    data = default_domain().toolset_json()
    assert data == TOOLSET.to_json()
    parsed = ToolSet.from_json(json.loads(json.dumps(data)))
    assert parsed.tools == TOOLS and parsed.read_tools == READ_TOOLS and parsed.shapes == SHAPES


@pytest.mark.parametrize("bad", [
    None, [], {}, {"tools": [], "read_tools": [], "shapes": {}, "extra": 1},
    {"tools": [{"name": "t"}], "read_tools": [], "shapes": {}},
    {"tools": [], "read_tools": [1], "shapes": {}},
    {"tools": [], "read_tools": [], "shapes": {"t": ["a"]}},
    {"tools": [], "read_tools": [], "shapes": {"t": ["a", 2]}},
])
def test_the_agent_refuses_a_malformed_toolset(bad) -> None:
    with pytest.raises(ValueError):
        ToolSet.from_json(bad)


def test_the_launcher_gives_the_agent_the_toolset_and_nothing_else_of_the_domain() -> None:
    assert set(default_domain().toolset_json()) == {"tools", "read_tools", "shapes"}


def test_one_pack_policy_is_used_as_is_and_two_are_combined_without_changing_hashes() -> None:
    single = load_policy(POLICY)
    assert single.op_hashes == parse_policy(POLICY.read_bytes()).op_hashes
    other = RiskPolicy({f"x_{op}": e for op, e in single.entries.items()},
                       {f"x_{op}": "0" * 64 for op in single.entries})
    combined = combine_policies([single, other])
    assert set(combined.entries) == set(single.entries) | set(other.entries)
    assert {op: combined.op_hashes[op] for op in single.entries} == dict(single.op_hashes)
    assert {op: combined.op_hashes[op] for op in other.entries} == dict(other.op_hashes)
    assert combine_policies([other, single]).op_hashes == combined.op_hashes


def test_an_operation_in_two_packs_policies_is_refused() -> None:
    single = load_policy(POLICY)
    with pytest.raises(PolicyError, match="in the risk policy of two packs"):
        combine_policies([single, replace(single)])
