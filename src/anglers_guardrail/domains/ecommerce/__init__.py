"""The e-commerce pack: refunds and customer-address changes, with their reads and fixture."""

from __future__ import annotations

from importlib.resources import files

from anglers_guardrail.agent.tools import READ_TOOLS, TOOLS
from anglers_guardrail.controller.executors import EXECUTORS, RESULTS
from anglers_guardrail.db.seed import seed_database
from anglers_guardrail.domain_api import ConsumableSpec, DomainPack
from anglers_guardrail.reads.tier0 import READERS
from anglers_guardrail.schemas.operations import OPERATIONS

PACK = DomainPack(
    name="ecommerce",
    operations=OPERATIONS,
    contracts=files("anglers_guardrail.contracts"),
    risk_policy=files("anglers_guardrail.risk").joinpath("policy.yaml"),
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
