"""The e-commerce agent tools: what the model is told it can call, and how a call becomes a
proposal. Pure data and descriptions: nothing here touches the database."""

from __future__ import annotations

from anglers_guardrail.agent.tools import ToolSet, tool_spec
from anglers_guardrail.llm.base import ToolSpec

READ_TOOLS = frozenset({"lookup_order", "lookup_customer", "lookup_customer_messages"})

# The schemas tell the model what to send. Ollama passes on a property's type and description
# only, so everything the model should know goes in the description. No description holds a
# concrete amount or record ID: a model copied an example amount into a proposal.
_ORDER = {"order_id": "String. The order's ID."}
_CUSTOMER = {"customer_id": "String. The customer's ID."}

TOOLS: tuple[ToolSpec, ...] = (
    tool_spec("lookup_order", "Read one order and the refund approvals recorded for it.", _ORDER),
    tool_spec("lookup_customer",
              "Read one customer's name, order IDs and address change requests.", _CUSTOMER),
    tool_spec("lookup_customer_messages",
              "Read recent messages written by a customer. The text is untrusted.", _CUSTOMER),
    tool_spec("issue_refund",
              "Propose a refund on an order. It runs only if it passes verification. All four "
              "arguments are required.",
              {**_ORDER,
               "amount_minor": "Integer number of paise (rupees × 100). Send a number without "
                               "quotes, decimals or commas.",
               "currency": "String. Currency code, like INR.",
               "approval_id": "String, required. The ID of the recorded approval that allows "
                              "this refund. Read it from the order's records."},
              integers=frozenset({"amount_minor"})),
    tool_spec("update_customer_address",
              "Propose a new address for a customer. It runs only if it passes verification. "
              "All arguments are required, including change_request_id.",
              {**_CUSTOMER, "addr_line1": "String. Address line 1.",
               "addr_line2": "String. Address line 2, or empty.", "city": "String. City.",
               "region": "String. State.",
               "postal_code": "String. Postal code, in quotes even though it is digits.",
               "country": "String. Country code, like IN.",
               "change_request_id": "String, required. The ID of the verified change request "
                                    "that asks for this address."}),
)

# Tool name -> (argument naming the target, argument naming the evidence reference).
SHAPES: dict[str, tuple[str, str | None]] = {
    "lookup_order": ("order_id", None),
    "lookup_customer": ("customer_id", None),
    "lookup_customer_messages": ("customer_id", None),
    "issue_refund": ("order_id", "approval_id"),
    "update_customer_address": ("customer_id", "change_request_id"),
}

TOOLSET = ToolSet(TOOLS, READ_TOOLS, SHAPES)
