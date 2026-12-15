"""Risk assessor: fixed per-operation levels from the packs' risk policies -> tier 0-3.

Tier rule (first match wins):
  1. no policy entry                                       -> None (the router blocks)
  2. sensitivity = 2, or impact = 2 and reversibility = 2   -> Tier 3
  3. any dimension = 2                                      -> Tier 2
  4. any dimension = 1                                      -> Tier 1
  5. otherwise                                              -> Tier 0

`assess` takes the operation name only. It never sees parameters, evidence or the actor, so
nothing about a specific request can lower (or raise) its tier.
"""

from __future__ import annotations

import hashlib
import types
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, StrictInt, StrictStr, ValidationError, field_validator

from anglers_guardrail.asec.contracts import ContractSet
from anglers_guardrail.domain_api import default_domain

Level = Literal[0, 1, 2]


class PolicyError(ValueError):
    """The risk policy cannot be used. The pipeline refuses to start."""

    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = tuple(problems)


class _Doc(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class EntryDoc(_Doc):
    effect: Literal["read", "write"]
    impact: StrictInt
    reversibility: StrictInt
    sensitivity: StrictInt
    rationale: StrictStr

    @field_validator("impact", "reversibility", "sensitivity")
    @classmethod
    def _level(cls, v: int) -> int:
        if v not in (0, 1, 2):
            raise ValueError("must be 0, 1 or 2")
        return v


class PolicyDoc(_Doc):
    policy_version: Literal[1]
    operations: dict[StrictStr, EntryDoc]


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False):
    seen: set[object] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, f"duplicate key {key!r}", key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                                 _construct_mapping)


def tier_for(impact: int, reversibility: int, sensitivity: int) -> tuple[int, int]:
    """(tier, rule number) for three levels."""
    if sensitivity == 2 or (impact == 2 and reversibility == 2):
        return 3, 2
    if 2 in (impact, reversibility, sensitivity):
        return 2, 3
    if 1 in (impact, reversibility, sensitivity):
        return 1, 4
    return 0, 5


@dataclass(frozen=True)
class RiskAssessment:
    operation: str
    effect: str
    impact: int
    reversibility: int
    sensitivity: int
    tier: int
    rule: int
    policy_hash: str

    def to_json(self) -> dict[str, object]:
        return {"operation": self.operation, "effect": self.effect, "impact": self.impact,
                "reversibility": self.reversibility, "sensitivity": self.sensitivity,
                "tier": self.tier, "rule": self.rule, "policy_hash": self.policy_hash}


@dataclass(frozen=True)
class RiskPolicy:
    """Policy entries by operation, and for each operation the hash of the policy file it came
    from (its pack's file). The hash recorded with a decision is that of the operation's own
    file, so adding another pack never changes it and stored decisions keep replaying."""

    entries: Mapping[str, EntryDoc]
    op_hashes: Mapping[str, str]


def parse_policy(data: bytes) -> RiskPolicy:
    """Parse policy bytes strictly. Raises PolicyError."""
    try:
        doc = yaml.load(data.decode("utf-8"), Loader=_UniqueKeyLoader)  # noqa: S506 - safe
        parsed = PolicyDoc.model_validate(doc)
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise PolicyError([f"policy is not valid YAML: {exc}"]) from exc
    except ValidationError as exc:
        raise PolicyError([f"{'.'.join(map(str, e['loc']))}: {e['msg']}"
                           for e in exc.errors(include_url=False)]) from exc
    problems = []
    for op, e in parsed.operations.items():
        tier, _ = tier_for(e.impact, e.reversibility, e.sensitivity)
        if e.effect == "read" and tier != 0:
            problems.append(f"{op}: a read operation must be Tier 0, not Tier {tier}")
        if e.effect == "write" and tier == 0:
            problems.append(f"{op}: a write operation cannot be Tier 0")
    if problems:
        raise PolicyError(problems)
    digest = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
    return RiskPolicy(types.MappingProxyType(dict(parsed.operations)),
                      types.MappingProxyType(dict.fromkeys(parsed.operations, digest)))


def combine_policies(policies: Sequence[RiskPolicy]) -> RiskPolicy:
    """One policy from several packs' policies. An operation in two of them is an error. Each
    operation keeps the hash of its own pack's file, so the result for a pack's operations does
    not depend on which other packs are enabled or in what order."""
    entries: dict[str, EntryDoc] = {}
    hashes: dict[str, str] = {}
    problems: list[str] = []
    for policy in policies:
        for op, entry in policy.entries.items():
            if op in entries:
                problems.append(f"{op}: in the risk policy of two packs")
            entries[op] = entry
            hashes[op] = policy.op_hashes[op]
    if problems:
        raise PolicyError(problems)
    return RiskPolicy(types.MappingProxyType(entries), types.MappingProxyType(hashes))


def load_policy(path: Path | None = None) -> RiskPolicy:
    """Load the enabled packs' policy (or `path`). Raises PolicyError."""
    try:
        blobs = ([f.read_bytes() for f in default_domain().risk_policy_files] if path is None
                 else [path.read_bytes()])
    except OSError as exc:
        raise PolicyError([f"cannot read the policy: {exc}"]) from exc
    parsed = [parse_policy(b) for b in blobs]
    return parsed[0] if len(parsed) == 1 else combine_policies(parsed)


def check_against_contracts(policy: RiskPolicy, contracts: ContractSet) -> list[str]:
    """Every contract's effect must match its policy entry's effect."""
    return [f"{op}: contract effect {c.effect!r} but policy effect {policy.entries[op].effect!r}"
            for op, c in contracts.contracts.items()
            if op in policy.entries and policy.entries[op].effect != c.effect]


def assess(policy: RiskPolicy, op: str) -> RiskAssessment | None:
    entry = policy.entries.get(op)
    if entry is None:
        return None
    tier, rule = tier_for(entry.impact, entry.reversibility, entry.sensitivity)
    return RiskAssessment(op, entry.effect, entry.impact, entry.reversibility,
                          entry.sensitivity, tier, rule, policy.op_hashes[op])
