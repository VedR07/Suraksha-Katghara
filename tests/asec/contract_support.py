"""Test support for M2: the update_customer_address operation (a fixture until M5) and a
minimal test-only evaluator that runs every obligation of a contract against the seeded DB.

The evaluator is NOT the M3 engine: it has no short-circuit and no SKIPPED. It exists so the
contracts can be checked end to end (e.g. that removing approver_not_actor lets a
self-approval through) before the resolver and engine are built.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from anglers_guardrail.asec.contracts import Const, Contract, load_contract_text
from anglers_guardrail.asec.predicates import EvalContext, Operand, PredicateResult, call_predicate
from anglers_guardrail.db.connections import resolver_read_conn
from anglers_guardrail.schemas.evidence import EvidenceRecord, EvidenceStatus, PermissionRow
from anglers_guardrail.schemas.operations import (
    OPERATIONS,
    CountryCode,
    OpSpec,
    StrictModel,
    id_type,
    safe_text,
)
from anglers_guardrail.schemas.proposal import Proposal

FIXTURES = Path(__file__).parent / "fixtures"
ADDRESS_CONTRACT_PATH = FIXTURES / "update_customer_address.yaml"


class AddressParams(StrictModel):
    addr_line1: safe_text(1, 200)
    addr_line2: safe_text(0, 200)
    city: safe_text(1, 100)
    region: safe_text(1, 100)
    postal_code: safe_text(1, 20)
    country: CountryCode


class AddressRefs(StrictModel):
    change_request_id: id_type("CRQ") | None = None


ADDRESS_SPEC = OpSpec("update_customer_address", "CUS", AddressParams, AddressRefs)
REGISTRY = {**OPERATIONS, ADDRESS_SPEC.name: ADDRESS_SPEC}

REFUND_CONTRACT_TEXT = (Path(__file__).parents[2] / "src" / "anglers_guardrail" / "contracts"
                        / "issue_refund.yaml").read_text("utf-8")
ADDRESS_CONTRACT_TEXT = ADDRESS_CONTRACT_PATH.read_text("utf-8")


def load(text: str, op: str) -> Contract:
    return load_contract_text(text, source=f"{op}.yaml", file_operation=op, registry=REGISTRY)


def resolve(contract: Contract, proposal: Proposal, actor_id: str,
            db: Path) -> dict[str, EvidenceRecord]:
    """Fetch every evidence entry by primary key, in resolution order."""
    conn = resolver_read_conn(db)
    records: dict[str, EvidenceRecord] = {}
    try:
        for name, entry in contract.evidence.items():
            if entry.key == "session.actor_id":
                key: object = actor_id
            elif entry.key.startswith(("target_id", "evidence_refs.")):
                key = proposal.field_value(entry.key)
                if key is None:
                    records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.MISSING_REF)
                    continue
            else:
                src = records[entry.keyed_from]
                if not src.found:
                    records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.UNAVAILABLE)
                    continue
                key = src.row[entry.key.split(".", 1)[1]]
                if key is None:
                    records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.KEY_NULL)
                    continue
            cur = conn.execute(f"SELECT * FROM {entry.table} WHERE id = ?", (key,))
            rows = cur.fetchall()
            if not rows:
                records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.NOT_FOUND,
                                               key=str(key))
                continue
            row = dict(zip([d[0] for d in cur.description], rows[0], strict=True))
            perms = None
            if entry.permissions:
                perms = tuple(PermissionRow(*r) for r in conn.execute(
                    "SELECT permission, granted_at, revoked_at FROM actor_permissions "
                    "WHERE actor_id = ?", (key,)))
            records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.FOUND,
                                           key=str(key), row=row, permissions=perms)
    finally:
        conn.close()
    return records


def evaluate_all(contract: Contract, proposal: Proposal, actor_id: str, db: Path,
                 now: datetime) -> dict[str, PredicateResult]:
    """Evaluate every obligation (no short-circuit). Test-only."""
    records = resolve(contract, proposal, actor_id, db)
    ctx = EvalContext(now)
    results: dict[str, PredicateResult] = {}
    for ob in contract.obligations:
        args: dict[str, object] = {}
        for arg_name, arg in ob.args.items():
            if isinstance(arg, Const):
                args[arg_name] = Operand("const", arg.value)
            elif arg.from_proposal:
                args[arg_name] = Operand(arg.path, proposal.field_value(arg.path))
            elif arg.field is None:
                args[arg_name] = records[arg.root]
            else:
                rec = records[arg.root]
                args[arg_name] = Operand(arg.path, rec.row[arg.field] if rec.found else None)
        results[ob.name] = call_predicate(ob.predicate, ctx, args)
    return results


def failures(results: dict[str, PredicateResult]) -> dict[str, str | None]:
    """Obligation name -> reason code, for every obligation that did not PASS."""
    return {name: r.reason_code for name, r in results.items() if r.outcome != "PASS"}
