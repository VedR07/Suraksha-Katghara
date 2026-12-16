"""The trading pack: limit orders in a sandbox with no matching engine, with their mandates,
reference prices and desk notes. Everything is synthetic; nothing is ever filled."""

from __future__ import annotations

from importlib.resources import files

import yaml

from anglers_guardrail.domain_api import DomainPack
from anglers_guardrail.domains.trading.executors import EXECUTORS, RESULTS
from anglers_guardrail.domains.trading.invariants import INVARIANTS
from anglers_guardrail.domains.trading.ops import OPERATIONS
from anglers_guardrail.domains.trading.predicates import PREDICATES
from anglers_guardrail.domains.trading.reads import READERS
from anglers_guardrail.domains.trading.seed import seed_trading

_HERE = files("anglers_guardrail.domains.trading")
_ACCESS = yaml.safe_load(_HERE.joinpath("access_policy.yaml").read_text("utf-8"))

PACK = DomainPack(
    name="trading",
    operations=OPERATIONS,
    contracts=_HERE.joinpath("contracts"),
    risk_policy=_HERE.joinpath("risk_policy.yaml"),
    access=_ACCESS,
    executors=EXECUTORS,
    results=RESULTS,
    readers=READERS,
    invariants=INVARIANTS,
    predicates=PREDICATES,
    migrations=_HERE.joinpath("migrations"),
    seed=seed_trading,
    # No agent tools in M8: the agent's toolset (and so every earlier evaluation) is unchanged.
)
