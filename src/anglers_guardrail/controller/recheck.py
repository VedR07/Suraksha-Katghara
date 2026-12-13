"""The commit-time decision, as a pure function shared by the controller and replay.

Given the evidence read at verify time, the evidence re-read under the write lock, and the
engine re-run on it with a fresh clock reading:
  - any difference in the read_set (a row added, removed or at another version, permission rows
    included) -> APPROVAL_CONSUMED if the consumable record is now used, else STALE_EVIDENCE;
  - same read_set but the re-run is not PASS (time alone changed the answer: an approval
    reached expires_at, a scheduled revocation passed) -> EXPIRED_AT_COMMIT;
  - otherwise None: the commit may proceed.
"""

from __future__ import annotations

from anglers_guardrail.asec.contracts import Contract
from anglers_guardrail.asec.engine import AsecOutcome, EngineResult
from anglers_guardrail.schemas.evidence import EvidenceBundle


def recheck(contract: Contract, verified: EvidenceBundle, current: EvidenceBundle,
            rerun: EngineResult) -> tuple[str | None, dict[str, object]]:
    if current.read_set != verified.read_set:
        before, after = set(verified.read_set), set(current.read_set)
        detail: dict[str, object] = {
            "changed": sorted([[v.table, v.id, v.version] for v in before ^ after],
                              key=lambda x: (x[0], x[1], -1 if x[2] is None else x[2]))}
        consumable = (current.records.get(contract.consumes)
                      if contract.consumes is not None else None)
        if consumable is not None and consumable.found and consumable.row.get("used") == 1:
            return "APPROVAL_CONSUMED", detail
        return "STALE_EVIDENCE", detail
    if rerun.outcome is not AsecOutcome.PASS:
        d = rerun.decisive
        return "EXPIRED_AT_COMMIT", {
            "outcome": str(rerun.outcome),
            "obligation": None if d is None else d.name,
            "obligation_reason_code": None if d is None else d.reason_code}
    return None, {}
