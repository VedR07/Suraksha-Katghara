"""Risk policy loader and assessor."""

from __future__ import annotations

import inspect
import itertools
from types import MappingProxyType

import pytest

from anglers_guardrail.asec.contracts import ContractSet, load_contracts
from anglers_guardrail.risk.assessor import (
    PolicyError,
    assess,
    check_against_contracts,
    load_policy,
    parse_policy,
    tier_for,
)

VALID = b"""policy_version: 1
operations:
  issue_refund: {effect: write, impact: 1, reversibility: 1, sensitivity: 1, rationale: r}
"""


def expected_tier(impact: int, reversibility: int, sensitivity: int) -> int:
    """The plan's tier rule, written out independently of the implementation."""
    if sensitivity == 2:
        return 3
    if impact == 2 and reversibility == 2:
        return 3
    if max(impact, reversibility, sensitivity) == 2:
        return 2
    if max(impact, reversibility, sensitivity) == 1:
        return 1
    return 0


@pytest.mark.parametrize(("i", "r", "s"), list(itertools.product((0, 1, 2), repeat=3)))
def test_tier_rule_for_all_27_combinations(i, r, s) -> None:
    assert tier_for(i, r, s)[0] == expected_tier(i, r, s)


def test_packaged_policy() -> None:
    policy = load_policy()
    risk = assess(policy, "issue_refund")
    assert (risk.tier, risk.rule, risk.effect) == (1, 4, "write")
    assert len(risk.policy_hash) == 64
    assert assess(policy, "delete_order") is None


def test_policy_hash_ignores_line_endings_only() -> None:
    crlf = VALID.replace(b"\n", b"\r\n")
    assert parse_policy(VALID).policy_hash == parse_policy(crlf).policy_hash
    assert parse_policy(VALID).policy_hash != parse_policy(VALID + b"# changed\n").policy_hash


def test_assessor_sees_only_the_operation_name() -> None:
    assert list(inspect.signature(assess).parameters) == ["policy", "op"]


@pytest.mark.parametrize("text", [
    VALID + b"  issue_refund: {effect: write, impact: 1, reversibility: 1, sensitivity: 1, "
            b"rationale: r}\n",                                                   # duplicate key
    VALID.replace(b"impact: 1", b"impact: 3"),                                  # out of range
    VALID.replace(b"impact: 1", b'impact: "1"'),                                # not an int
    VALID.replace(b"impact: 1", b"impact: true"),                               # bool
    VALID.replace(b"rationale: r", b"rationale: r, threshold: 100"),            # extra key
    VALID.replace(b"effect: write", b"effect: read"),                           # read at tier 1
    VALID.replace(b"impact: 1, reversibility: 1, sensitivity: 1",
                  b"impact: 0, reversibility: 0, sensitivity: 0"),             # write at tier 0
    VALID.replace(b"effect: write", b"effect: delete"),                         # unknown effect
    VALID.replace(b"policy_version: 1", b"policy_version: 2"),                  # version
    VALID.replace(b", rationale: r", b""),                                      # missing field
    b"operations: [",                                                           # not YAML
    b"\xff\xfe",                                                                # not UTF-8
])
def test_bad_policies_are_rejected(text) -> None:
    with pytest.raises(PolicyError):
        parse_policy(text)


def test_effect_must_match_the_contract() -> None:
    read_policy = parse_policy(b"""policy_version: 1
operations:
  issue_refund: {effect: read, impact: 0, reversibility: 0, sensitivity: 0, rationale: r}
""")
    problems = check_against_contracts(read_policy, load_contracts())
    assert problems and "issue_refund" in problems[0]
    assert check_against_contracts(load_policy(), load_contracts()) == []
    assert check_against_contracts(read_policy, ContractSet(MappingProxyType({}),
                                                            MappingProxyType({}))) == []
