"""The e-commerce pack: refunds and customer-address changes, with their reads and fixture."""

from __future__ import annotations

from importlib.resources import files

import yaml

from anglers_guardrail.domain_api import ConsumableSpec, DomainPack
from anglers_guardrail.domains.ecommerce.executors import EXECUTORS, RESULTS
from anglers_guardrail.domains.ecommerce.invariants import INVARIANTS
from anglers_guardrail.domains.ecommerce.ops import OPERATIONS
from anglers_guardrail.domains.ecommerce.predicates import PREDICATES
from anglers_guardrail.domains.ecommerce.reads import READERS
from anglers_guardrail.domains.ecommerce.seed import seed_database
from anglers_guardrail.domains.ecommerce.tools import READ_TOOLS, SHAPES, TOOLS

_HERE = files("anglers_guardrail.domains.ecommerce")
_ACCESS = yaml.safe_load(_HERE.joinpath("access_policy.yaml").read_text("utf-8"))

PACK = DomainPack(
    name="ecommerce",
    operations=OPERATIONS,
    contracts=_HERE.joinpath("contracts"),
    risk_policy=_HERE.joinpath("risk_policy.yaml"),
    access=_ACCESS,
    consumables=(ConsumableSpec("approvals", scope_column="operation"),
                 ConsumableSpec("change_requests"), ConsumableSpec("reversal_approvals"),
                 ConsumableSpec("revert_approvals")),
    executors=EXECUTORS,
    results=RESULTS,
    readers=READERS,
    invariants=INVARIANTS,
    predicates=PREDICATES,
    migrations=_HERE.joinpath("migrations"),
    contract_history=_HERE.joinpath("contract_history"),
    seed=seed_database,
    tools=TOOLS,
    read_tools=READ_TOOLS,
    tool_shapes=SHAPES,
)
