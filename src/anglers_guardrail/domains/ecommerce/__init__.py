"""The e-commerce pack: refunds and customer-address changes, with their reads and fixture."""

from __future__ import annotations

from importlib.resources import files

from anglers_guardrail.agent.tools import READ_TOOLS, TOOLS
from anglers_guardrail.controller.executors import EXECUTORS, RESULTS
from anglers_guardrail.db.seed import seed_database
from anglers_guardrail.domain_api import ConsumableSpec, DomainPack
from anglers_guardrail.domains.ecommerce.ops import OPERATIONS
from anglers_guardrail.reads.tier0 import READERS

_HERE = files("anglers_guardrail.domains.ecommerce")

PACK = DomainPack(
    name="ecommerce",
    operations=OPERATIONS,
    contracts=_HERE.joinpath("contracts"),
    risk_policy=_HERE.joinpath("risk_policy.yaml"),
    access={},
    consumables=(ConsumableSpec("approvals", scope_column="operation"),
                 ConsumableSpec("change_requests")),
    executors=EXECUTORS,
    results=RESULTS,
    readers=READERS,
    seed=seed_database,
    tools=TOOLS,
    read_tools=READ_TOOLS,
)
