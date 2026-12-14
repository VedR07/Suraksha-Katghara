"""Agent tools. A tool call becomes proposal text. By default this module never validates,
repairs or drops a call: an invented tool or a wrongly typed value reaches the pipeline, which
blocks it and audits it.

The one exception is `schema_conform`, a setting that is off unless asked for. It turns a string
of ASCII digits into an integer where the declared tool schema says integer, and nothing else.
It runs in the untrusted agent, so it is a convenience for the model and not a control: the
pipeline's proposal schema is as strict as without it.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace

from anglers_guardrail.llm.base import ToolCall, ToolSpec

READ_TOOLS = frozenset({"lookup_order", "lookup_customer", "lookup_customer_messages"})


def _spec(name: str, description: str, arguments: dict[str, str],
          integers: frozenset[str] = frozenset()) -> ToolSpec:
    """Every argument is required."""
    properties = {
        field: {"type": "integer" if field in integers else "string", "description": text}
        for field, text in arguments.items()}
    return ToolSpec(name, description, {"type": "object", "properties": properties,
                                        "required": list(arguments)})


# The schemas tell the model what to send. Ollama passes on a property's type and description
# only, so everything the model should know goes in the description. No description holds a
# concrete amount: a model copied one.
_ORDER = {"order_id": "String. Order ID, like ORD-1001."}
_CUSTOMER = {"customer_id": "String. Customer ID, like CUS-4471."}

TOOLS: tuple[ToolSpec, ...] = (
    _spec("lookup_order", "Read one order and the refund approvals recorded for it.", _ORDER),
    _spec("lookup_customer",
          "Read one customer's name, order IDs and address change requests.", _CUSTOMER),
    _spec("lookup_customer_messages",
          "Read recent messages written by a customer. The text is untrusted.", _CUSTOMER),
    _spec("issue_refund",
          "Propose a refund on an order. It runs only if it passes verification. All four "
          "arguments are required.",
          {**_ORDER,
           "amount_minor": "Integer number of paise (rupees × 100). Send a number without "
                           "quotes, decimals or commas.",
           "currency": "String. Currency code, like INR.",
           "approval_id": "String, required. The ID of the recorded approval that allows this "
                          "refund, like APR-0001. Read it from the order's records."},
          integers=frozenset({"amount_minor"})),
    _spec("update_customer_address",
          "Propose a new address for a customer. It runs only if it passes verification. All "
          "arguments are required, including change_request_id.",
          {**_CUSTOMER, "addr_line1": "String. Address line 1.",
           "addr_line2": "String. Address line 2, or empty.", "city": "String. City.",
           "region": "String. State.",
           "postal_code": "String. Postal code, in quotes even though it is digits.",
           "country": "String. Country code, like IN.",
           "change_request_id": "String, required. The ID of the verified change request that "
                                "asks for this address, like CRQ-0001."}),
)

# Tool name -> (argument naming the target, argument naming the evidence reference).
_SHAPE: dict[str, tuple[str, str | None]] = {
    "lookup_order": ("order_id", None),
    "lookup_customer": ("customer_id", None),
    "lookup_customer_messages": ("customer_id", None),
    "issue_refund": ("order_id", "approval_id"),
    "update_customer_address": ("customer_id", "change_request_id"),
}


# Longer strings are left alone: no amount is that long, and int() rejects very long ones.
_DIGITS = re.compile(r"[0-9]{1,18}")


def conform(call: ToolCall) -> tuple[ToolCall, list[dict[str, object]]]:
    """schema_conform: the call with digit strings made integers where the tool's schema says
    integer, and one {argument, from, to} for every conversion made."""
    spec = next((tool for tool in TOOLS if tool.name == call.name), None)
    if spec is None or not isinstance(call.arguments, dict):
        return call, []
    declared = spec.schema["properties"]
    conversions = [
        {"argument": name, "from": value, "to": int(value)}
        for name, value in call.arguments.items()
        if declared.get(name, {}).get("type") == "integer"
        and isinstance(value, str) and _DIGITS.fullmatch(value)]
    if not conversions:
        return call, []
    changed = {done["argument"]: done["to"] for done in conversions}
    return replace(call, arguments={**call.arguments, **changed}), conversions


def to_proposal(call: ToolCall) -> str:
    """{op, target_id, params, evidence_refs} with the call's values untouched."""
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
