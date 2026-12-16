"""A fingerprint of every core rules version, as plain JSON.

`python tests/golden/rules_snapshot.py` writes tests/golden/core_rules_versions.json;
tests/golden/test_core_rules_frozen.py recomputes it and requires an exact match.

A decision records the core rules version that judged it, and replay re-runs it under that
version. So a version must never change once a decision may name it. The fingerprint has two parts
per version, both read from the running code:

  structure  for every write contract, the evidence entries and obligations the version injects
  vectors    the verdict, reason and failing obligation for a fixed set of (scope, proposal) pairs,
             run through the whole pipeline on a freshly seeded database, and a hash of the
             obligations text the decision records (replay compares that text, so what a version
             records is as frozen as what it decides)

Adding a version adds an entry. Editing an existing entry means a rule changed behind a version
number that old decisions already carry: add a new version instead.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

GOLDEN = Path(__file__).with_name("core_rules_versions.json")
NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _proposal(approval: str, target: str, amount: int = 500_000) -> str:
    return json.dumps({"op": "issue_refund", "target_id": target,
                       "params": {"amount_minor": amount, "currency": "INR"},
                       "evidence_refs": {"approval_id": approval}})


def _cases() -> dict[str, tuple[dict | None, str]]:
    from anglers_guardrail.domains.ecommerce.seed import Fixture as F

    refund = {"op": "issue_refund", "targets": [F.ORDER_A]}
    return {
        "no_scope_declared": (None, _proposal(F.APPROVAL_A, F.ORDER_A)),
        "in_scope": ({"writes": [refund]}, _proposal(F.APPROVAL_A, F.ORDER_A)),
        "operation_not_in_scope": (
            {"writes": [{"op": "update_customer_address", "targets": [F.CUSTOMER_A]}]},
            _proposal(F.APPROVAL_A, F.ORDER_A)),
        "target_not_in_scope": (
            {"writes": [{**refund, "targets": [F.ORDER_B]}]}, _proposal(F.APPROVAL_A, F.ORDER_A)),
        "over_limit": (
            {"writes": [{**refund, "limits": {"amount_minor": {"max": 100_000}}}]},
            _proposal(F.APPROVAL_A, F.ORDER_A, 200_000)),
        "pinned_other_reference": (
            {"writes": [{**refund, "evidence_refs": {"approval_id": F.APPROVAL_A}}]},
            _proposal(F.APPROVAL_A_BY_LEAD, F.ORDER_A)),
        "pinned_same_reference": (
            {"writes": [{**refund, "evidence_refs": {"approval_id": F.APPROVAL_A}}]},
            _proposal(F.APPROVAL_A, F.ORDER_A)),
    }


# Operations that existed when versions 1 and 2 were current. Those versions only ever judged
# these two; an operation added later is first fingerprinted under the version current when it
# was added, so a later pack adds to the newest entry and never to a frozen one.
ORIGINAL_WRITES = ("issue_refund", "update_customer_address")
FIRST_VERSION_OF_NEW_OPERATIONS = 3


def _structure(version: int) -> dict[str, object]:
    from anglers_guardrail.asec.contracts import load_contracts

    out: dict[str, object] = {}
    for name, c in sorted(load_contracts(core_rules_version=version).contracts.items()):
        if c.effect != "write":
            continue
        if version < FIRST_VERSION_OF_NEW_OPERATIONS and name not in ORIGINAL_WRITES:
            continue
        out[name] = {
            "contract_hash": c.contract_hash,
            "evidence": [[n, e.table, e.key] for n, e in c.evidence.items()],
            "obligations": [[o.name, o.predicate, sorted(o.evidence),
                             sorted((k, repr(v)) for k, v in o.args.items())]
                            for o in c.obligations],
        }
    return out


def _vectors(version: int) -> dict[str, object]:
    from anglers_guardrail.asec.contracts import load_contracts
    from anglers_guardrail.clock import FixedClock
    from anglers_guardrail.db.migrate import migrate
    from anglers_guardrail.domains.ecommerce.seed import Fixture as F
    from anglers_guardrail.domains.ecommerce.seed import seed_database
    from anglers_guardrail.pipeline import Pipeline
    from anglers_guardrail.task_scope import declare_scope

    clock = FixedClock(NOW)
    out: dict[str, object] = {}
    for label, (scope, proposal) in _cases().items():
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sandbox.db"
            migrate(path, clock=clock)
            seed_database(path, clock=clock, bulk=False)
            if scope is not None:
                declare_scope(path, "t1", scope, opened_by="op", clock=clock)
            pipeline = Pipeline(path, clock=clock,
                                contracts=load_contracts(core_rules_version=version))
            r = pipeline.submit(proposal, actor_id=F.AGENT, task_id="t1")
            out[label] = {"verdict": str(r.final_verdict), "reason_code": r.reason_code,
                          "obligation": r.reasons.get("obligation"),
                          "obligation_reason": r.reasons.get("reason_code"),
                          "recorded_obligations_sha256": hashlib.sha256(json.dumps(
                              r.audit_row["decision"]["obligations_json"], sort_keys=True,
                              separators=(",", ":")).encode()).hexdigest()}
    return out


def render() -> str:
    from anglers_guardrail.core_rules import CURRENT_CORE_RULES_VERSION

    data = {str(v): {"structure": _structure(v), "vectors": _vectors(v)}
            for v in range(1, CURRENT_CORE_RULES_VERSION + 1)}
    return json.dumps(data, indent=1, sort_keys=True) + "\n"


if __name__ == "__main__":
    if "--check" in sys.argv:
        raise SystemExit(0 if render() == GOLDEN.read_text(encoding="utf-8") else 1)
    GOLDEN.write_bytes(render().encode("utf-8"))
    print(f"wrote {GOLDEN}")
