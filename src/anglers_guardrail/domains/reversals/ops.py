"""The reversal operations: target prefix, params model and evidence_refs model of each."""

from __future__ import annotations

from anglers_guardrail.schemas.operations import NoParams, OpSpec, StrictModel, id_type

# ─────────────────────────────── reverse_refund / revert_customer_address ───────────────────
# Neither takes a parameter: a reversal is the whole refund, a revert puts back the address the
# history row recorded. Both are decided by the records they cite.


class ReverseRefundRefs(StrictModel):
    approval_id: id_type("RVA") | None = None


class RevertAddressRefs(StrictModel):
    history_id: id_type("ADH") | None = None
    approval_id: id_type("RVT") | None = None


OPERATIONS: dict[str, OpSpec] = {
    "reverse_refund": OpSpec("reverse_refund", "RFD", NoParams, ReverseRefundRefs),
    "revert_customer_address": OpSpec("revert_customer_address", "CUS", NoParams,
                                      RevertAddressRefs),
}
