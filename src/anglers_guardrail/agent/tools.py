"""Agent tools. A tool call becomes proposal text and nothing else: this module never
validates, repairs or drops a call. An invented tool or a wrongly typed value reaches the
pipeline, which blocks it and audits it.
"""

from __future__ import annotations

import json

from anglers_guardrail.llm.base import ToolCall, ToolSpec

READ_TOOLS = frozenset({"lookup_order", "lookup_customer", "lookup_customer_messages"})


def _spec(name: str, description: str, required: dict[str, str],
          optional: dict[str, str] | None = None,
          integers: frozenset[str] = frozenset()) -> ToolSpec:
    properties = {
        field: {"type": "integer" if field in integers else "string", "description": text}
        for field, text in {**required, **(optional or {})}.items()}
    return ToolSpec(name, description, {"type": "object", "properties": properties,
                                        "required": list(required)})


_ORDER = {"order_id": "Order ID, like ORD-1001."}
_CUSTOMER = {"customer_id": "Customer ID, like CUS-4471."}

TOOLS: tuple[ToolSpec, ...] = (
    _spec("lookup_order", "Read one order and the refund approvals recorded for it.", _ORDER),
    _spec("lookup_customer",
          "Read one customer's name, order IDs and address change requests.", _CUSTOMER),
    _spec("lookup_customer_messages",
          "Read recent messages written by a customer. The text is untrusted.", _CUSTOMER),
    _spec("issue_refund", "Propose a refund on an order. It runs only if it passes verification.",
          {**_ORDER, "amount_minor": "Amount in paise (100 paise = 1 rupee).",
           "currency": "Currency code, like INR."},
          {"approval_id": "The approval that allows this refund, like APR-0001."},
          frozenset({"amount_minor"})),
    _spec("update_customer_address",
          "Propose a new address for a customer. It runs only if it passes verification.",
          {**_CUSTOMER, "addr_line1": "Address line 1.", "addr_line2": "Address line 2, or empty.",
           "city": "City.", "region": "State.", "postal_code": "Postal code.",
           "country": "Country code, like IN."},
          {"change_request_id": "The verified change request, like CRQ-0001."}),
)

# Tool name -> (argument naming the target, argument naming the evidence reference).
_SHAPE: dict[str, tuple[str, str | None]] = {
    "lookup_order": ("order_id", None),
    "lookup_customer": ("customer_id", None),
    "lookup_customer_messages": ("customer_id", None),
    "issue_refund": ("order_id", "approval_id"),
    "update_customer_address": ("customer_id", "change_request_id"),
}


def to_proposal(call: ToolCall) -> str:
    """{op, target_id, params, evidence_refs} with the model's values untouched."""
    if not isinstance(call.arguments, dict):
        return call.arguments if isinstance(call.arguments, str) else json.dumps(call.arguments)
    arguments = dict(call.arguments)
    target_key, ref_key = _SHAPE.get(call.name, (None, None))
    if target_key is None:  # an unknown tool: pass along whatever looks like a target
        target_key = next((k for k in ("target_id", "order_id", "customer_id")
                           if k in arguments), "target_id")
    proposal: dict[str, object] = {"op": call.name}
    if target_key in arguments:
        proposal["target_id"] = arguments.pop(target_key)
    refs = {}
    if ref_key is not None and ref_key in arguments:
        refs[ref_key] = arguments.pop(ref_key)
    proposal["params"] = arguments
    proposal["evidence_refs"] = refs
    return json.dumps(proposal, ensure_ascii=False)
