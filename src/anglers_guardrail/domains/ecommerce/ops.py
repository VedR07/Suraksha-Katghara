"""The e-commerce operations: target prefix, params model and evidence_refs model of each.

Types and syntactic bounds live here; what the values must agree with lives in the operation's
YAML contract (`contracts/`). The contract loader checks that both describe the same fields.
The generic building blocks (strict models, id types, text bounds) are the core's, in
`anglers_guardrail.schemas.operations`.
"""

from __future__ import annotations

from anglers_guardrail.schemas.operations import (
    AmountMinor,
    CountryCode,
    CurrencyCode,
    NoParams,
    NoRefs,
    OpSpec,
    StrictModel,
    id_type,
    safe_text,
)

# ─────────────────────────────── issue_refund ─────────────────────────────────────────────


class IssueRefundParams(StrictModel):
    amount_minor: AmountMinor
    currency: CurrencyCode


class IssueRefundRefs(StrictModel):
    approval_id: id_type("APR") | None = None


# ─────────────────────────────── update_customer_address ──────────────────────────────────
# Length bounds match the CHECKs on customers and change_requests.


class AddressParams(StrictModel):
    addr_line1: safe_text(1, 200)
    addr_line2: safe_text(0, 200)
    city: safe_text(1, 100)
    region: safe_text(1, 100)
    postal_code: safe_text(1, 20)
    country: CountryCode


class AddressRefs(StrictModel):
    change_request_id: id_type("CRQ") | None = None


# ─────────────────────────────── Registry ─────────────────────────────────────────────────
# One entry per operation that has a contract.

OPERATIONS: dict[str, OpSpec] = {
    "issue_refund": OpSpec("issue_refund", "ORD", IssueRefundParams, IssueRefundRefs),
    "update_customer_address": OpSpec("update_customer_address", "CUS", AddressParams,
                                      AddressRefs),
    "lookup_order": OpSpec("lookup_order", "ORD", NoParams, NoRefs),
    "lookup_customer": OpSpec("lookup_customer", "CUS", NoParams, NoRefs),
    "lookup_customer_messages": OpSpec("lookup_customer_messages", "CUS", NoParams, NoRefs),
}
