"""Per-operation proposal schemas: target prefix, params model and evidence_refs model.

Types and syntactic bounds live here; what the values must agree with lives in the operation's
YAML contract. The contract loader checks that both describe the same fields.

Every model is strict: unknown keys are rejected, and no value is coerced (no "500" -> 500, no
500.0 -> 500, no true -> 1). Evidence refs are optional at this level: an omitted (or null) ref
is reported as missing, which the router turns into REQUEST_EVIDENCE (X3), not a schema error.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

# ASCII-only classes: full-width or non-Latin digits never match.
ID_PATTERN = r"^[A-Z]{3}-[0-9]{1,20}$"
ID_MAX_LENGTH = 24
MAX_AMOUNT_MINOR = 10**12  # far below SQLite's int64 limit; no overflow in any sum


def id_type(prefix: str):
    """A record id with a fixed prefix, e.g. id_type("APR") accepts APR-5001 only."""
    if len(prefix) != 3 or not prefix.isascii() or not prefix.isupper():
        raise ValueError(f"bad id prefix: {prefix!r}")
    return Annotated[str, StringConstraints(strict=True, pattern=rf"^{prefix}-[0-9]{{1,20}}$",
                                            max_length=ID_MAX_LENGTH)]


RecordId = Annotated[str, StringConstraints(strict=True, pattern=ID_PATTERN,
                                            max_length=ID_MAX_LENGTH)]
OpName = Annotated[str, StringConstraints(strict=True, pattern=r"^[a-z][a-z0-9_]{0,63}$")]
CurrencyCode = Annotated[str, StringConstraints(strict=True, pattern=r"^[A-Z]{3}$")]
CountryCode = Annotated[str, StringConstraints(strict=True, pattern=r"^[A-Z]{2}$")]
AmountMinor = Annotated[int, Field(strict=True, ge=1, le=MAX_AMOUNT_MINOR)]

# Control, format (zero-width, bidi overrides), surrogate, private-use and unassigned characters.
_FORBIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})


def _no_hidden_characters(value: str) -> str:
    for ch in value:
        if unicodedata.category(ch) in _FORBIDDEN_CATEGORIES:
            raise ValueError(f"character U+{ord(ch):04X} is not allowed")
    return value


def safe_text(min_length: int, max_length: int):
    """Free-standing text field (e.g. an address line): length bounds matching the DB CHECKs,
    and no hidden characters. Such fields are still bound by a contract predicate (X6)."""
    return Annotated[
        str,
        StringConstraints(strict=True, min_length=min_length, max_length=max_length),
        AfterValidator(_no_hidden_characters),
    ]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class NoParams(StrictModel):
    """For operations that take no params (`"params": {}`)."""


class NoRefs(StrictModel):
    """For operations that take no evidence refs (`"evidence_refs": {}`)."""


@dataclass(frozen=True)
class OpSpec:
    name: str
    target_prefix: str
    params_model: type[StrictModel]
    refs_model: type[StrictModel]

    @property
    def target_type(self):
        return id_type(self.target_prefix)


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
