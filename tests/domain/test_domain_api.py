"""Merging packs into a Domain: what it accepts and every inconsistency it refuses."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from anglers_guardrail.asec.predicates import PREDICATES
from anglers_guardrail.domain_api import (
    ConsumableSpec,
    CoreParts,
    DomainError,
    DomainPack,
    InvariantSpec,
    build_domain,
    default_domain,
    merge_access,
)
from anglers_guardrail.llm.base import ToolSpec
from anglers_guardrail.schemas.operations import NoParams, NoRefs, OpSpec

HERE = Path(__file__).parent
CORE = CoreParts(
    access={"tables": {"evidence": ["actors"], "untrusted": [], "audit": ["decisions"]},
            "roles": {"r": {"read_only": True, "read": {"actors": "all"}}}},
    predicates={}, invariants=(InvariantSpec("CORE_ONE", sql="SELECT 1 WHERE 0"),),
    migrations=HERE)


def pack(name: str = "a", **kw) -> DomainPack:
    base = DomainPack(
        name=name, operations={f"op_{name}": OpSpec(f"op_{name}", "ORD", NoParams, NoRefs)},
        contracts=HERE, risk_policy=HERE / "x.yaml",
        access={"tables": {"evidence": [f"t_{name}"], "untrusted": [], "audit": []},
                "roles": {"r": {"read": {f"t_{name}": "all"}}}})
    return replace(base, **kw)


def problems(*packs: DomainPack) -> tuple[str, ...]:
    with pytest.raises(DomainError) as info:
        build_domain(list(packs), CORE)
    return info.value.problems


def test_two_packs_merge_into_one_domain() -> None:
    domain = build_domain([pack("a"), pack("b")], CORE)
    assert domain.packs == ("a", "b") and sorted(domain.operations) == ["op_a", "op_b"]
    assert domain.access["tables"]["evidence"] == ["actors", "t_a", "t_b"]
    assert domain.access["roles"]["r"]["read"] == {"actors": "all", "t_a": "all", "t_b": "all"}
    assert [i.name for i in domain.invariants] == ["CORE_ONE"]


def test_the_merged_domain_is_read_only() -> None:
    domain = build_domain([pack("a")], CORE)
    with pytest.raises(TypeError):
        domain.operations["x"] = None  # type: ignore[index]


def test_the_default_domain_is_the_enabled_packs() -> None:
    from anglers_guardrail.bootstrap import ENABLED

    domain = default_domain()
    assert domain.packs == ENABLED == ("ecommerce", "reversals", "trading")
    assert set(domain.operations) == {
        "issue_refund", "update_customer_address", "lookup_order", "lookup_customer",
        "lookup_customer_messages", "reverse_refund", "revert_customer_address",
        "submit_order", "cancel_order", "lookup_desk_notes"}
    assert set(domain.consumables) == {"approvals", "change_requests", "reversal_approvals",
                                       "revert_approvals"}
    assert default_domain() is domain


def test_a_pack_listed_twice_is_refused() -> None:
    assert any("listed twice" in p for p in problems(pack("a"), pack("a")))


def test_an_operation_declared_by_two_packs_is_refused() -> None:
    b = pack("b", operations={"op_a": OpSpec("op_a", "ORD", NoParams, NoRefs)})
    assert any("op_a declared by two packs" in p for p in problems(pack("a"), b))


def test_a_table_claimed_by_two_packs_or_the_core_is_refused() -> None:
    b = pack("b", access={"tables": {"evidence": ["t_a"], "untrusted": [], "audit": []},
                          "roles": {}})
    assert any("t_a claimed by a and b" in p for p in problems(pack("a"), b))
    c = pack("c", access={"tables": {"evidence": ["actors"], "untrusted": [], "audit": []},
                          "roles": {}})
    assert any("actors claimed by the core and c" in p for p in problems(c))


def test_a_table_listed_as_two_kinds_is_refused() -> None:
    odd = pack("a", access={"tables": {"evidence": ["t"], "untrusted": ["t"], "audit": []},
                            "roles": {}})
    assert any("t listed more than once" in p for p in problems(odd))


def test_a_consumable_must_be_an_evidence_table() -> None:
    bad = pack("a", consumables=(ConsumableSpec("nope"),))
    assert any("consumable nope is not an evidence table" in p for p in problems(bad))
    twice = pack("a", consumables=(ConsumableSpec("t_a"), ConsumableSpec("t_a")))
    assert any("declared twice" in p for p in problems(twice))


def test_executors_readers_and_results_must_belong_to_declared_operations() -> None:
    spec = ("spec", lambda: None)
    assert any("executor for ghost" in p for p in problems(pack("a", executors={"ghost": spec})))
    assert any("reader for ghost" in p
               for p in problems(pack("a", readers={"ghost": lambda c, k: None})))
    assert any("both an executor and a reader" in p for p in problems(
        pack("a", executors={"op_a": spec}, readers={"op_a": lambda c, k: None})))
    assert any("result builder for op_a" in p
               for p in problems(pack("a", results={"op_a": lambda *a: {}})))


def test_a_predicate_name_cannot_be_reused() -> None:
    core = replace(CORE, predicates={"exists": PREDICATES["exists"]})
    dup = pack("a", predicates=(PREDICATES["exists"],))
    with pytest.raises(DomainError, match="predicate exists declared twice"):
        build_domain([dup], core)


def test_an_invariant_or_tool_name_cannot_be_reused() -> None:
    inv = InvariantSpec("CORE_ONE", sql="SELECT 1 WHERE 0")
    assert any("invariant CORE_ONE declared twice" in p for p in problems(
        pack("a", invariants=(inv,))))
    tool = ToolSpec("t", "d", {})
    assert any("tool t declared twice" in p for p in problems(
        pack("a", tools=(tool,)), pack("b", tools=(tool,))))
    assert any("read tool x is not a tool" in p for p in problems(
        pack("a", read_tools=frozenset({"x"}))))


def test_every_problem_is_reported_at_once() -> None:
    bad = pack("a", consumables=(ConsumableSpec("nope"),),
               executors={"ghost": ("s", lambda: None)})
    assert len(problems(bad)) == 2


def test_an_invariant_needs_exactly_one_of_sql_and_check() -> None:
    with pytest.raises(ValueError):
        InvariantSpec("X")
    with pytest.raises(ValueError):
        InvariantSpec("X", sql="SELECT 1", check=lambda conn: [])


def test_access_fragments_cannot_grant_the_same_table_twice_to_a_role() -> None:
    a = {"roles": {"r": {"read": {"t": "all"}}}}
    with pytest.raises(DomainError, match="read.t granted twice"):
        merge_access([a, a])
    with pytest.raises(DomainError, match="disagree on read_only"):
        merge_access([{"roles": {"r": {"read_only": True}}},
                      {"roles": {"r": {"read_only": False}}}])
    merged = merge_access([{"roles": {"r": {"insert": ["x"]}}},
                           {"roles": {"r": {"insert": ["x", "y"]}}}])
    assert merged["roles"]["r"]["insert"] == ["x", "y"]
