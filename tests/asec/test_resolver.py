"""Evidence resolver: one read snapshot, read_set, record statuses, fail-closed errors, and the
rule that its only test seam (the private `_query`) is unreachable from config, CLI or agent."""

from __future__ import annotations

import ast
import dataclasses
import inspect
import json
import re
import sqlite3
from pathlib import Path

import pytest
from contract_support import ADDRESS_CONTRACT_TEXT, REFUND_CONTRACT_TEXT, REGISTRY, load, run

import anglers_guardrail
from anglers_guardrail import config
from anglers_guardrail.asec.contracts import EvidenceEntry
from anglers_guardrail.asec.engine import AsecOutcome
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.evidence import resolver
from anglers_guardrail.evidence.resolver import ResolverError, resolve
from anglers_guardrail.schemas.evidence import EvidenceStatus, RowVersion
from anglers_guardrail.schemas.proposal import parse_proposal
from helpers import allow_refund

SRC = Path(anglers_guardrail.__file__).parent


@pytest.fixture(scope="module")
def refund_contract():
    return load(REFUND_CONTRACT_TEXT, "issue_refund")


@pytest.fixture(scope="module")
def address_contract():
    return load(ADDRESS_CONTRACT_TEXT, "update_customer_address")


def refund_proposal(target=F.ORDER_A, amount=500_000, approval: str | None = F.APPROVAL_A):
    refs = {} if approval is None else {"approval_id": approval}
    return parse_proposal(json.dumps({
        "op": "issue_refund", "target_id": target,
        "params": {"amount_minor": amount, "currency": "INR"}, "evidence_refs": refs}),
        registry=REGISTRY)


ADDRESS = {"addr_line1": "88, Lake View Road", "addr_line2": "Tower B, Flat 1203",
           "city": "Bengaluru", "region": "Karnataka", "postal_code": "560034", "country": "IN"}


def address(target=F.CUSTOMER_A, crq: str | None = F.CRQ_A_VERIFIED, **changes) -> dict:
    refs = {} if crq is None else {"change_request_id": crq}
    return {"op": "update_customer_address", "target_id": target,
            "params": {**ADDRESS, **changes}, "evidence_refs": refs}


def statuses(bundle) -> dict[str, EvidenceStatus]:
    return {name: r.status for name, r in bundle.records.items()}


def recording_query(monkeypatch) -> list[tuple[str, tuple]]:
    calls: list[tuple[str, tuple]] = []
    real = resolver._query

    def spy(conn, sql, params, limit):
        calls.append((sql, params))
        return real(conn, sql, params, limit)

    monkeypatch.setattr(resolver, "_query", spy)
    return calls


# ─────────────────────────────── Records and read_set ─────────────────────────────────────


def test_bundle_holds_every_record_in_dependency_order(refund_contract, db) -> None:
    bundle = resolve(refund_contract, refund_proposal(), actor_id=F.AGENT, db_path=db)
    assert list(bundle.records) == ["actor", "order", "approval", "approver"]
    assert all(r.status is EvidenceStatus.FOUND for r in bundle.records.values())
    assert bundle.records["approver"].key == F.MANAGER
    assert bundle.records["approval"].row["max_amount_minor"] == 500_000
    assert bundle.records["actor"].permissions  # loaded because the entry asks for them
    assert bundle.records["order"].permissions is None


def test_read_set_lists_every_row_read_with_its_version(refund_contract, db, raw) -> None:
    bundle = resolve(refund_contract, refund_proposal(), actor_id=F.AGENT, db_path=db)
    expected = {RowVersion("actors", F.AGENT, 1), RowVersion("orders", F.ORDER_A, 1),
                RowVersion("approvals", F.APPROVAL_A, 1), RowVersion("actors", F.MANAGER, 1)}
    for actor in (F.AGENT, F.MANAGER):
        for perm_id, version in raw.execute(
                "SELECT id, version FROM actor_permissions WHERE actor_id = ?", (actor,)):
            expected.add(RowVersion("actor_permissions", perm_id, version))
    assert set(bundle.read_set) == expected
    assert len(bundle.read_set) == len(expected)  # no row listed twice


def test_versions_in_the_read_set_follow_the_database(refund_contract, db, raw) -> None:
    allow_refund(raw, raw, approval_id=F.APPROVAL_A_BY_LEAD, order_id=F.ORDER_A, amount=1)
    bundle = resolve(refund_contract, refund_proposal(), actor_id=F.AGENT, db_path=db)
    assert RowVersion("orders", F.ORDER_A, 2) in bundle.read_set


def test_nonexistent_records(refund_contract, db) -> None:
    bundle = resolve(refund_contract, refund_proposal(target="ORD-1010", approval="APR-5999"),
                     actor_id="ACT-9999", db_path=db)
    assert statuses(bundle) == {"actor": EvidenceStatus.NOT_FOUND,
                                "order": EvidenceStatus.NOT_FOUND,
                                "approval": EvidenceStatus.NOT_FOUND,
                                "approver": EvidenceStatus.UNAVAILABLE}
    assert bundle.read_set == ()


def test_missing_ref_is_never_looked_up(refund_contract, db, monkeypatch) -> None:
    calls = recording_query(monkeypatch)
    bundle = resolve(refund_contract, refund_proposal(approval=None), actor_id=F.AGENT,
                     db_path=db)
    assert statuses(bundle)["approval"] is EvidenceStatus.MISSING_REF
    assert statuses(bundle)["approver"] is EvidenceStatus.UNAVAILABLE
    assert not any("approvals" in sql for sql, _ in calls)
    assert {params for _, params in calls} == {(F.AGENT,), (F.ORDER_A,)}


def test_null_key_column(address_contract, db) -> None:
    # CRQ-7002 is pending: verified_by is NULL, so there is no verifier to look up.
    proposal = parse_proposal(json.dumps(address(crq=F.CRQ_A_PENDING)), registry=REGISTRY)
    bundle = resolve(address_contract, proposal, actor_id=F.AGENT, db_path=db)
    assert statuses(bundle)["verifier"] is EvidenceStatus.KEY_NULL
    result = run(address_contract, address(crq=F.CRQ_A_PENDING), F.AGENT, db)
    assert result.outcome is AsecOutcome.FAIL
    assert result.engine.decisive.name == "change_request_verified"


# ─────────────────────────────── One read snapshot ────────────────────────────────────────


def test_all_lookups_come_from_one_snapshot(refund_contract, db, raw, monkeypatch) -> None:
    """A writer commits between the resolver's first and second lookups: the resolver must
    still see the state from before the commit, for every record."""
    real = resolver._query
    committed: list[bool] = []

    def interleaved(conn, sql, params, limit):
        out = real(conn, sql, params, limit)
        if not committed:
            allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=500_000)
            committed.append(True)
        return out

    monkeypatch.setattr(resolver, "_query", interleaved)
    bundle = resolve(refund_contract, refund_proposal(), actor_id=F.AGENT, db_path=db)
    assert committed == [True]
    approval, order = bundle.records["approval"].row, bundle.records["order"].row
    assert (approval["used"], approval["version"]) == (0, 1)
    assert (order["refunded_minor"], order["version"]) == (0, 1)
    # ... and the write really happened.
    assert raw.execute("SELECT used, version FROM approvals WHERE id = ?",
                       (F.APPROVAL_A,)).fetchone() == (1, 2)
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone() == (500_000,)


def test_connection_is_closed_and_transaction_ended(refund_contract, db, monkeypatch) -> None:
    seen: list[sqlite3.Connection] = []
    real = resolver._query

    def keep(conn, sql, params, limit):
        seen.append(conn)
        assert conn.in_transaction  # every lookup runs inside the read transaction
        return real(conn, sql, params, limit)

    monkeypatch.setattr(resolver, "_query", keep)
    resolve(refund_contract, refund_proposal(), actor_id=F.AGENT, db_path=db)
    assert seen and len({id(c) for c in seen}) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        seen[0].execute("SELECT 1")


# ─────────────────────────────── Fail closed ──────────────────────────────────────────────


def test_ambiguous_primary_key_lookup_is_undecidable(refund_contract, db, monkeypatch) -> None:
    real = resolver._query

    def duplicated(conn, sql, params, limit):
        cols, rows = real(conn, sql, params, limit)
        if "approvals" in sql:
            rows = rows * 2
        return cols, rows

    monkeypatch.setattr(resolver, "_query", duplicated)
    result = run(refund_contract, {"op": "issue_refund", "target_id": F.ORDER_A,
                                   "params": {"amount_minor": 500_000, "currency": "INR"},
                                   "evidence_refs": {"approval_id": F.APPROVAL_A}}, F.AGENT, db)
    assert result.evidence.records["approval"].status is EvidenceStatus.AMBIGUOUS
    assert result.outcome is AsecOutcome.UNDECIDABLE
    assert result.reason_code == "OBLIGATION_UNDECIDABLE"
    assert result.engine.decisive.name == "approval_exists"


def test_database_error_is_a_resolver_error(refund_contract, db, monkeypatch) -> None:
    def broken(conn, sql, params, limit):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(resolver, "_query", broken)
    with pytest.raises(ResolverError):
        resolve(refund_contract, refund_proposal(), actor_id=F.AGENT, db_path=db)
    result = run(refund_contract, {"op": "issue_refund", "target_id": F.ORDER_A,
                                   "params": {"amount_minor": 1, "currency": "INR"},
                                   "evidence_refs": {"approval_id": F.APPROVAL_A}}, F.AGENT, db)
    assert (result.outcome, result.reason_code) == (AsecOutcome.ERROR, "RESOLVER_ERROR")
    assert result.engine is None and result.evidence is None


def test_missing_database_is_a_resolver_error(refund_contract, tmp_path) -> None:
    missing = tmp_path / "nowhere.db"
    with pytest.raises(ResolverError):
        resolve(refund_contract, refund_proposal(), actor_id=F.AGENT, db_path=missing)
    assert not missing.exists()  # the resolver never creates a database


def test_untrusted_table_is_refused_at_runtime(refund_contract, db) -> None:
    """The loader already rejects such a contract; the resolver checks again (defence in
    depth) for a Contract object built or edited in code."""
    evidence = dict(refund_contract.evidence)
    evidence["order"] = dataclasses.replace(evidence["order"], table="customer_messages")
    forged = dataclasses.replace(refund_contract, evidence=evidence)
    with pytest.raises(ResolverError, match="not in the trust registry"):
        resolve(forged, refund_proposal(), actor_id=F.AGENT, db_path=db)


def test_non_string_key_is_an_error_status(refund_contract, db) -> None:
    evidence = dict(refund_contract.evidence)
    # Key the approver from a numeric column: the key is an int, so no lookup is made.
    evidence["approver"] = dataclasses.replace(evidence["approver"],
                                               key="approval.max_amount_minor")
    forged = dataclasses.replace(refund_contract, evidence=evidence)
    bundle = resolve(forged, refund_proposal(), actor_id=F.AGENT, db_path=db)
    assert bundle.records["approver"].status is EvidenceStatus.ERROR


# ─────────────────────────────── The test seam is test-only ───────────────────────────────


def test_resolve_has_no_injectable_parameters() -> None:
    assert list(inspect.signature(resolve).parameters) == ["contract", "proposal", "actor_id",
                                                           "db_path", "task_id"]
    assert list(inspect.signature(resolver._query).parameters) == ["conn", "sql", "params",
                                                                   "limit"]
    assert list(inspect.signature(resolver.read_evidence).parameters) == [
        "conn", "contract", "proposal", "actor_id", "task_id"]


def test_read_evidence_requires_a_transaction(refund_contract, db) -> None:
    from anglers_guardrail.db.connections import resolver_read_conn

    conn = resolver_read_conn(db)
    try:
        with pytest.raises(ResolverError, match="inside a transaction"):
            resolver.read_evidence(conn, refund_contract, refund_proposal(), actor_id=F.AGENT)
    finally:
        conn.close()


def test_resolver_has_no_mutable_or_optional_module_state() -> None:
    """No flag, hook list or registry a caller could set to change resolver behaviour."""
    for name, value in vars(resolver).items():
        if name.startswith("__"):
            continue
        assert value is not None, name
        assert not isinstance(value, list | dict | set | bytearray), name


def test_resolver_reads_no_environment_or_settings() -> None:
    names = {n.id for n in ast.walk(ast.parse(inspect.getsource(resolver)))
             if isinstance(n, ast.Name)}
    assert not names & {"os", "environ", "getenv", "Settings", "config"}


def test_nothing_outside_the_resolver_mentions_the_seam() -> None:
    offenders = [p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py")
                 if p != SRC / "evidence" / "resolver.py"
                 and re.search(r"\b_query\b", p.read_text("utf-8"))]
    assert offenders == []


def test_settings_expose_no_resolver_switch() -> None:
    assert {f.name for f in dataclasses.fields(config.Settings)} == {
        "db_path", "busy_timeout_s", "hash_chain_enabled"}
    used = set()
    for path in SRC.rglob("*.py"):
        used |= set(re.findall(r"ANGLER_[A-Z_]+", path.read_text("utf-8")))
    assert used == {"ANGLER_DB_PATH", "ANGLER_BUSY_TIMEOUT_S", "ANGLER_HASH_CHAIN"}


def test_untrusted_side_and_cli_do_not_import_the_resolver() -> None:
    paths = [*(SRC / "agent").glob("*.py"), *(SRC / "llm").glob("*.py"), SRC / "cli.py"]
    for path in paths:
        tree = ast.parse(path.read_text("utf-8"))
        modules = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        modules |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import)
                    for a in n.names}
        bad = {m for m in modules if m and m.startswith("anglers_guardrail.evidence")}
        assert bad == set(), path.relative_to(SRC).as_posix()


def test_evidence_entry_has_no_override_fields() -> None:
    # The resolver's behaviour is fixed by the contract shape alone.
    assert {f.name for f in dataclasses.fields(EvidenceEntry)} == {
        "name", "table", "key", "permissions", "keyed_from", "ref"}
