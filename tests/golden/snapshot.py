"""A snapshot of everything a domain pack contributes, as plain JSON.

`python tests/golden/snapshot.py` writes tests/golden/domain_snapshot.json. The committed file was
generated from the code before the M7.6 refactor (commit 9b77af7); tests/golden/
test_domain_snapshot.py recomputes it and requires an exact match, so the refactor cannot change
a contract hash, a policy, a schema, a registry or a checksum without a test failing.

Nothing here is typed by hand: every value is read from the loaded code and files. The only part
that changes with the refactor is `_sources()`, which says where to fetch each piece from.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import sys
from collections.abc import Mapping
from pathlib import Path

SNAPSHOT = Path(__file__).with_name("domain_snapshot.json")


def _jsonable(value: object) -> object:
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: _jsonable(getattr(value, f.name)) for f in dataclasses.fields(value)}
    if isinstance(value, enum.Enum):
        return str(value.value)
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(_jsonable(v) for v in value)
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json")
    return repr(value)


def _sources() -> dict[str, object]:
    """The pieces, fetched from where the code keeps them (pre-refactor locations)."""
    from anglers_guardrail.asec.contracts import TrustRegistry, load_contracts
    from anglers_guardrail.asec.predicates import CONSUMABLE_TABLES, PREDICATES
    from anglers_guardrail.audit.integrity import _INVARIANT_SQL
    from anglers_guardrail.db.connections import load_access_policy, schema_catalog
    from anglers_guardrail.db.migration_files import load_migrations
    from anglers_guardrail.domains.ecommerce.executors import EXECUTORS, RESULTS
    from anglers_guardrail.domains.ecommerce.ops import OPERATIONS
    from anglers_guardrail.domains.ecommerce.reads import READERS
    from anglers_guardrail.domains.ecommerce.tools import READ_TOOLS, TOOLS
    from anglers_guardrail.risk.assessor import load_policy
    from anglers_guardrail.schemas.result import MESSAGES

    return {
        "contracts": load_contracts(),
        "risk_policy": load_policy(),
        "access_policy": load_access_policy(),
        "operations": OPERATIONS,
        "catalog": schema_catalog(),
        "trust": TrustRegistry.from_access_policy(),
        "consumables": CONSUMABLE_TABLES,
        "predicates": PREDICATES,
        "invariants": _INVARIANT_SQL,
        "executors": EXECUTORS,
        "results": RESULTS,
        "readers": READERS,
        "tools": TOOLS,
        "read_tools": READ_TOOLS,
        "migrations": load_migrations(),
        "messages": MESSAGES,
    }


def compute() -> dict[str, object]:
    s = _sources()
    contracts = s["contracts"]
    ops = {
        name: {"target_prefix": spec.target_prefix,
               "params": spec.params_model.model_json_schema(),
               "refs": spec.refs_model.model_json_schema()}
        for name, spec in s["operations"].items()}
    predicates = {
        name: {"args": _jsonable(spec.args), "same_type": _jsonable(spec.same_type)}
        for name, spec in s["predicates"].items()}
    # What the contract loader treats as scoped by an `operation` column (rule L10).
    catalog = s["catalog"]
    scoped = sorted(t for t, cols in catalog.tables.items() if "operation" in cols)
    return {
        "contracts": {op: _jsonable(c) for op, c in contracts.contracts.items()},
        "contract_errors": {op: _jsonable(e) for op, e in contracts.errors.items()},
        "risk_policy": {"hash": s["risk_policy"].policy_hash,
                        "entries": _jsonable(s["risk_policy"].entries)},
        "access_policy": _jsonable(s["access_policy"]),
        "operations": ops,
        "catalog": _jsonable(catalog.tables),
        "trust": _jsonable(s["trust"]),
        "consumable_tables": sorted(s["consumables"]),
        "tables_with_operation_column": scoped,
        "predicates": predicates,
        "invariants": {"order": list(s["invariants"]),
                       "sql": {k: " ".join(v.split()) for k, v in s["invariants"].items()}},
        "executors": {op: _jsonable(spec) for op, (spec, _fn) in s["executors"].items()},
        "results": sorted(s["results"]),
        "readers": sorted(s["readers"]),
        "tools": _jsonable(s["tools"]),
        "read_tools": sorted(s["read_tools"]),
        "migrations": [[m.version, m.name, m.sha256] for m in s["migrations"]],
        "messages": dict(s["messages"]),
    }


def render() -> str:
    return json.dumps(compute(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    SNAPSHOT.write_text(render(), encoding="utf-8", newline="\n")
    print(f"wrote {SNAPSHOT} ({SNAPSHOT.stat().st_size} bytes)", file=sys.stderr)
