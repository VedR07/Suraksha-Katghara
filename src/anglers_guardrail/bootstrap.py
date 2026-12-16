"""The composition root: the one place that names the domain packs.

`ENABLED` is an explicit list. A pack runs inside the controller's transaction, so nothing is
discovered from a directory, a plugin entry point or the environment: adding a pack is a code
change here, reviewed like any other.

The core never imports this module except through `domain_api.default_domain()` (deferred, on
first use). Applications (the CLI, the demo, the experiments) and tests may import packs.
"""

from __future__ import annotations

import importlib
from importlib.resources import files

import yaml

from anglers_guardrail.asec.predicates import PREDICATES
from anglers_guardrail.audit.integrity import CORE_INVARIANTS
from anglers_guardrail.domain_api import CoreParts, Domain, DomainPack, build_domain

ENABLED = ("ecommerce", "reversals", "trading")


def core_parts() -> CoreParts:
    text = files("anglers_guardrail.db").joinpath("access_policy.yaml").read_text("utf-8")
    return CoreParts(access=yaml.safe_load(text), predicates=PREDICATES,
                     invariants=CORE_INVARIANTS,
                     migrations=files("anglers_guardrail.db.migrations"))


def load_packs(names: tuple[str, ...] = ENABLED) -> list[DomainPack]:
    return [importlib.import_module(f"anglers_guardrail.domains.{name}").PACK for name in names]


def build_default_domain() -> Domain:
    return build_domain(load_packs(), core_parts())
