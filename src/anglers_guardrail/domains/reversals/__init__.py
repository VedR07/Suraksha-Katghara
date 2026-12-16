"""The reversals pack: compensating operations (reverse_refund, revert_customer_address) on the
e-commerce schema. The tables, grants, single-use declarations and invariants they need are part of
the e-commerce pack (migration 007); this pack holds the operations, contracts, executors and risk
policy, so the e-commerce policy file (whose hash old decisions record) never changes."""

from __future__ import annotations

from importlib.resources import files

from anglers_guardrail.domain_api import DomainPack
from anglers_guardrail.domains.reversals.executors import EXECUTORS, RESULTS
from anglers_guardrail.domains.reversals.ops import OPERATIONS

_HERE = files("anglers_guardrail.domains.reversals")

PACK = DomainPack(
    name="reversals",
    operations=OPERATIONS,
    contracts=_HERE.joinpath("contracts"),
    risk_policy=_HERE.joinpath("risk_policy.yaml"),
    access={},
    executors=EXECUTORS,
    results=RESULTS,
)
