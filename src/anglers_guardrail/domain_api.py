"""What a domain pack gives the core, and how packs are merged into one `Domain`.

The core (engine, predicates, loader, resolver, router, controller steps, audit, service, agent
graph) knows no domain: it never names an operation, a business table or a business column. A
domain pack is a trusted Python package under `anglers_guardrail/domains/` that declares its
operations, contracts, risk entries, access-policy fragment, tables, single-use evidence,
executors, Tier 0 reads, extra predicates, invariants, seed data and agent tools as a
`DomainPack`. `build_domain` merges the packs with the core's own parts, refuses any collision or
gap, and returns the `Domain` the rest of the system is given.

This module imports nothing from the packs. Packs are named in one place (`bootstrap.py`), and
code outside the applications reaches the merged result through `default_domain()`. A pack is
code that runs inside the controller, so packs are listed explicitly there: nothing is scanned or
loaded from a path, a plugin entry point or the environment.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from anglers_guardrail.asec.predicates import PredicateSpec
    from anglers_guardrail.controller.executors import Executor, WriteSpec
    from anglers_guardrail.llm.base import ToolSpec
    from anglers_guardrail.reads.tier0 import Reader
    from anglers_guardrail.schemas.operations import OpSpec


class DomainError(ValueError):
    """The packs cannot be merged into one consistent domain."""

    def __init__(self, problems: Sequence[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = tuple(problems)


@dataclass(frozen=True)
class ConsumableSpec:
    """Single-use evidence: a row that one ALLOW consumes (`used`, `used_at`,
    `used_by_decision_id` and `version` columns, keyed by `id`).

    `expiry_column` is the column the contract must check with `current` (rule L9).
    `scope_column`, when set, is a column naming the operation the record may be used for; a
    contract that cites the record must pin it to its own operation with `matches_exactly`
    (rule L10).
    """

    table: str
    expiry_column: str = "expires_at"
    scope_column: str | None = None


@dataclass(frozen=True)
class InvariantSpec:
    """A ledger rule checked by `angler integrity` and after every integration test.

    Either `sql` (a SELECT whose first column is the id of each violating record) or `check`
    (a function of the integrity connection returning those ids)."""

    name: str
    sql: str | None = None
    check: Callable[[sqlite3.Connection], Sequence[str]] | None = None

    def __post_init__(self) -> None:
        if (self.sql is None) == (self.check is None):
            raise ValueError(f"invariant {self.name}: give exactly one of sql and check")


@dataclass(frozen=True)
class DomainPack:
    name: str
    operations: Mapping[str, OpSpec]
    contracts: Traversable  # a directory holding one <operation>.yaml per operation
    risk_policy: Traversable  # a policy.yaml
    access: Mapping[str, Any]  # {tables: {evidence, untrusted, audit}, roles: {role: fragment}}
    consumables: tuple[ConsumableSpec, ...] = ()
    executors: Mapping[str, tuple[WriteSpec, Executor]] = field(default_factory=dict)
    results: Mapping[str, Callable[..., dict[str, object]]] = field(default_factory=dict)
    readers: Mapping[str, Reader] = field(default_factory=dict)
    predicates: tuple[PredicateSpec, ...] = ()
    invariants: tuple[InvariantSpec, ...] = ()
    migrations: Traversable | None = None  # numbered files that continue the global sequence
    seed: Callable[..., Any] | None = None
    tools: tuple[ToolSpec, ...] = ()
    read_tools: frozenset[str] = frozenset()
    # tool name -> (argument naming the target, argument naming the evidence reference)
    tool_shapes: Mapping[str, tuple[str, str | None]] = field(default_factory=dict)
    # Earlier texts of contracts that were later changed, one <operation>.<sha256>.yaml each, so
    # a decision made under an old text can still be replayed under exactly that text.
    contract_history: Traversable | None = None


@dataclass(frozen=True)
class CoreParts:
    """What the core itself contributes, so a domain is never built from packs alone."""

    access: Mapping[str, Any]
    predicates: Mapping[str, PredicateSpec]
    invariants: tuple[InvariantSpec, ...]
    migrations: Traversable


@dataclass(frozen=True)
class Domain:
    """The merged result. Immutable. Everything the core needs from the domain is here."""

    packs: tuple[str, ...]
    operations: Mapping[str, OpSpec]
    contract_dirs: tuple[Traversable, ...]
    risk_policy_files: tuple[Traversable, ...]
    access: Mapping[str, Any]  # the merged access policy, in the YAML's shape
    consumables: Mapping[str, ConsumableSpec]
    executors: Mapping[str, tuple[WriteSpec, Executor]]
    results: Mapping[str, Callable[..., dict[str, object]]]
    readers: Mapping[str, Reader]
    predicates: Mapping[str, PredicateSpec]
    invariants: tuple[InvariantSpec, ...]
    migration_dirs: tuple[Traversable, ...]  # core first, then packs in order
    seeds: Mapping[str, Callable[..., Any]]
    tools: tuple[ToolSpec, ...]
    read_tools: frozenset[str]
    tool_shapes: Mapping[str, tuple[str, str | None]]
    contract_history_dirs: tuple[Traversable, ...] = ()

    @property
    def consumable_tables(self) -> frozenset[str]:
        return frozenset(self.consumables)

    def toolset_json(self) -> dict[str, object]:
        """The agent's tools as plain data, in the shape `agent.tools.ToolSet.from_json` reads.
        The untrusted agent process is given this and imports no domain code."""
        return {"tools": [{"name": t.name, "description": t.description, "schema": t.schema}
                          for t in self.tools],
                "read_tools": sorted(self.read_tools),
                "shapes": {k: list(v) for k, v in self.tool_shapes.items()}}


def consumed_without_allow(consumables: Mapping[str, ConsumableSpec]) -> InvariantSpec:
    """Every consumed single-use record was consumed by an ALLOW decision. Generic over the
    declared consumables, so a pack that adds one gets the check without writing it."""
    union = " UNION ALL ".join(
        f"SELECT id, used_by_decision_id FROM {table} WHERE used = 1"  # noqa: S608 - declared names
        for table in consumables)
    # The table names were checked as plain identifiers by build_domain.
    return InvariantSpec("CONSUMED_WITHOUT_ALLOW", sql=(
        f"SELECT x.id FROM ({union}) AS x "  # noqa: S608
        "LEFT JOIN decisions AS d ON d.decision_id = x.used_by_decision_id "
        "WHERE d.final_verdict IS NOT 'ALLOW'"))


def _dupes(names: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    return sorted({n for n in names if n in seen or seen.add(n)})


def merge_access(parts: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Merge access-policy fragments: table lists are concatenated, and each role's per-table
    grants are unioned. Two fragments naming the same table for the same role and grant kind is
    an error, so one pack can never widen another pack's table."""
    tables: dict[str, list[str]] = {"evidence": [], "untrusted": [], "audit": []}
    roles: dict[str, dict[str, Any]] = {}
    top: dict[str, Any] = {}
    problems: list[str] = []
    for part in parts:
        for kind in tables:
            tables[kind] += list(part.get("tables", {}).get(kind, ()))
        for key, value in part.items():
            if key not in ("tables", "roles"):
                top.setdefault(key, [])
                top[key] += [v for v in value if v not in top[key]]
        for role, fragment in part.get("roles", {}).items():
            merged = roles.setdefault(role, {})
            for grant, value in fragment.items():
                if grant == "read_only":
                    if merged.setdefault("read_only", value) != value:
                        problems.append(f"role {role}: fragments disagree on read_only")
                elif isinstance(value, Mapping):
                    target = merged.setdefault(grant, {})
                    for table, cols in value.items():
                        if grant == "trigger_read":
                            inner = target.setdefault(table, {})
                            for t, c in cols.items():
                                if t in inner:
                                    problems.append(f"role {role}: {grant}.{table}.{t} twice")
                                inner[t] = c
                        else:
                            if table in target:
                                problems.append(f"role {role}: {grant}.{table} granted twice")
                            target[table] = cols
                else:
                    merged.setdefault(grant, [])
                    merged[grant] += [v for v in value if v not in merged[grant]]
    if problems:
        raise DomainError(problems)
    return {"tables": tables, **top, "roles": roles}


def build_domain(packs: Sequence[DomainPack], core: CoreParts) -> Domain:
    """Merge `packs` with the core's parts. Raises DomainError listing every problem."""
    problems: list[str] = []
    problems += [f"pack {n} listed twice" for n in _dupes([p.name for p in packs])]

    operations: dict[str, OpSpec] = {}
    for pack in packs:
        for op, spec in pack.operations.items():
            if op in operations:
                problems.append(f"operation {op} declared by two packs")
            operations[op] = spec

    owner: dict[str, str] = {}
    for pack in packs:
        for kind in ("evidence", "untrusted", "audit"):
            for table in pack.access.get("tables", {}).get(kind, ()):
                if table in owner:
                    problems.append(f"table {table} claimed by {owner[table]} and {pack.name}")
                owner[table] = pack.name
    core_tables = {t for kind in ("evidence", "untrusted", "audit")
                   for t in core.access.get("tables", {}).get(kind, ())}
    problems += [f"table {t} claimed by the core and {owner[t]}" for t in sorted(core_tables)
                 if t in owner]
    try:
        access = merge_access([core.access, *(p.access for p in packs)])
    except DomainError as exc:
        problems += exc.problems
        access = {"tables": {"evidence": [], "untrusted": [], "audit": []}, "roles": {}}
    named = {kind: access["tables"][kind] for kind in ("evidence", "untrusted", "audit")}
    every = [t for kind in named.values() for t in kind]
    problems += [f"table {t} listed more than once" for t in _dupes(every)]

    consumables: dict[str, ConsumableSpec] = {}
    for pack in packs:
        for spec in pack.consumables:
            if not (spec.table.isidentifier() and spec.table.isascii()
                    and (spec.scope_column is None or spec.scope_column.isidentifier())
                    and spec.expiry_column.isidentifier()):
                problems.append(f"consumable {spec.table}: names must be plain identifiers")
            if spec.table in consumables:
                problems.append(f"consumable {spec.table} declared twice")
            if spec.table not in named["evidence"]:
                problems.append(f"consumable {spec.table} is not an evidence table")
            consumables[spec.table] = spec

    executors: dict[str, Any] = {}
    results: dict[str, Callable[..., dict[str, object]]] = {}
    readers: dict[str, Any] = {}
    for pack in packs:
        for op in pack.executors:
            if op not in pack.operations:
                problems.append(f"executor for {op}, which pack {pack.name} does not declare")
            if op in pack.readers:
                problems.append(f"{op} has both an executor and a reader")
        for op in pack.readers:
            if op not in pack.operations:
                problems.append(f"reader for {op}, which pack {pack.name} does not declare")
        for op in pack.results:
            if op not in pack.executors:
                problems.append(f"result builder for {op}, which has no executor")
        executors.update(pack.executors)
        results.update(pack.results)
        readers.update(pack.readers)

    predicates: dict[str, Any] = dict(core.predicates)
    for pack in packs:
        for spec in pack.predicates:
            if spec.name in predicates:
                problems.append(f"predicate {spec.name} declared twice")
            predicates[spec.name] = spec

    # Core invariants, then the one generic over the declared consumables, then the packs' own.
    invariants = [*core.invariants, *([consumed_without_allow(consumables)] if consumables else []),
                  *(i for p in packs for i in p.invariants)]
    problems += [f"invariant {n} declared twice" for n in _dupes([i.name for i in invariants])]

    tools = tuple(t for p in packs for t in p.tools)
    problems += [f"tool {n} declared twice" for n in _dupes([t.name for t in tools])]
    read_tools = frozenset().union(*(p.read_tools for p in packs)) if packs else frozenset()
    problems += [f"read tool {n} is not a tool"
                 for n in sorted(read_tools - {t.name for t in tools})]
    shapes: dict[str, tuple[str, str | None]] = {}
    for pack in packs:
        for name, shape in pack.tool_shapes.items():
            if name in shapes:
                problems.append(f"tool shape {name} declared twice")
            shapes[name] = shape
    problems += [f"tool shape {n} is not a tool"
                 for n in sorted(set(shapes) - {t.name for t in tools})]

    if problems:
        raise DomainError(problems)
    return Domain(
        packs=tuple(p.name for p in packs),
        operations=MappingProxyType(operations),
        contract_dirs=tuple(p.contracts for p in packs),
        risk_policy_files=tuple(p.risk_policy for p in packs),
        access=access,
        consumables=MappingProxyType(consumables),
        executors=MappingProxyType(executors),
        results=MappingProxyType(results),
        readers=MappingProxyType(readers),
        predicates=MappingProxyType(predicates),
        invariants=tuple(invariants),
        migration_dirs=(core.migrations, *(p.migrations for p in packs if p.migrations)),
        seeds=MappingProxyType({p.name: p.seed for p in packs if p.seed is not None}),
        tools=tools,
        read_tools=read_tools,
        tool_shapes=MappingProxyType(shapes),
        contract_history_dirs=tuple(p.contract_history for p in packs if p.contract_history),
    )


@cache
def default_domain() -> Domain:
    """The domain the packaged system runs: the packs listed in `bootstrap.ENABLED`. This is the
    one place the core reaches for the composition root; the import is deferred so that the core
    never imports a pack when it is loaded."""
    from anglers_guardrail.bootstrap import build_default_domain

    return build_default_domain()
