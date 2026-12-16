"""The trading operations: target prefix, params model and evidence_refs model of each.

A limit order is the only order there is: `submit_order` has a `limit_price_minor` and no order
type, so a market order has no way to be written (it fails the schema). Quantities and prices
are bounded here and in the database (bounds.py).
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from anglers_guardrail.domains.trading.bounds import MAX_ORDER_QTY, MAX_PRICE_MINOR
from anglers_guardrail.schemas.operations import NoParams, NoRefs, OpSpec, StrictModel, id_type

Quantity = Annotated[int, Field(strict=True, ge=1, le=MAX_ORDER_QTY)]
PriceMinor = Annotated[int, Field(strict=True, ge=1, le=MAX_PRICE_MINOR)]
# A pattern rather than a Literal: the contract checker types a field as int or str.
Side = Annotated[str, Field(strict=True, pattern=r"^(buy|sell)$")]


class SubmitOrderParams(StrictModel):
    side: Side
    quantity: Quantity
    limit_price_minor: PriceMinor


class SubmitOrderRefs(StrictModel):
    mandate_id: id_type("MND") | None = None


OPERATIONS: dict[str, OpSpec] = {
    "submit_order": OpSpec("submit_order", "INS", SubmitOrderParams, SubmitOrderRefs),
    "cancel_order": OpSpec("cancel_order", "TRD", NoParams, NoRefs),
    "lookup_desk_notes": OpSpec("lookup_desk_notes", "INS", NoParams, NoRefs),
}
