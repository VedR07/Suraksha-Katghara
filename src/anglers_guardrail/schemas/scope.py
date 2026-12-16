"""TaskScope: what one task may do, declared by the operator before the agent runs.

A scope lists the write operations the task may perform: for each, the exact target ids, optional
per-parameter limits, and how many times (`max_count`, default 1). It can also restrict which
subjects a read may touch. It is parsed strictly (unknown keys refused, nothing coerced) and has
one canonical JSON form, so the same scope always has the same SHA-256.

Limits of the mechanism: a scope only narrows what the contracts already allow. It is as precise
as the operator who wrote it, and it bounds each request and the per-entry count; it is not a
running total across different entries.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from anglers_guardrail.schemas.operations import MAX_AMOUNT_MINOR, OpName, RecordId

SCOPE_SCHEMA_VERSION = 1
MAX_ENTRIES = 50
MAX_TARGETS = 100
MAX_COUNT = 100
MAX_SCOPE_BYTES = 65_536

ParamName = Annotated[str, Field(strict=True, pattern=r"^[a-z][a-z0-9_]{0,63}$")]
LimitValue = Annotated[int, Field(strict=True, ge=0, le=MAX_AMOUNT_MINOR)]


class ScopeInvalid(ValueError):
    """The scope text is not a valid TaskScope."""


class _Model(BaseModel):
    # Not StrictModel: nested objects arrive as dicts from JSON, and every scalar field below
    # carries its own strict constraint instead.
    model_config = ConfigDict(extra="forbid", frozen=True)


class Limit(_Model):
    """A bound on one proposal parameter: at most `max`, or exactly `exact`. Exactly one."""

    max: LimitValue | None = None
    exact: LimitValue | None = None

    @model_validator(mode="after")
    def _one_bound(self) -> Limit:
        if (self.max is None) == (self.exact is None):
            raise ValueError("a limit has exactly one of max or exact")
        return self


class ScopeEntry(_Model):
    op: OpName
    targets: Annotated[list[RecordId], Field(min_length=1, max_length=MAX_TARGETS)]
    limits: dict[ParamName, Limit] = {}
    # Optional pins on the proposal's evidence_refs: {"approval_id": "APR-5001"} lets this entry
    # match only a proposal that cites exactly that record. Absent or empty: no pin.
    evidence_refs: Annotated[dict[ParamName, RecordId], Field(max_length=8)] = {}
    max_count: Annotated[int, Field(strict=True, ge=1, le=MAX_COUNT)] = 1

    @model_validator(mode="after")
    def _distinct_targets(self) -> ScopeEntry:
        if len(set(self.targets)) != len(self.targets):
            raise ValueError("duplicate target in a scope entry")
        return self

    def ref_problem(self, refs: Mapping[str, object]) -> str | None:
        """Why the proposal's evidence_refs miss this entry's pins, or None when every pin holds.
        A pinned reference the proposal does not cite is a miss."""
        for name, pinned in self.evidence_refs.items():
            if refs.get(name) != pinned:
                return f"evidence_refs.{name} is not the reference this task was given"
        return None

    def limit_problem(self, params: Mapping[str, object]) -> str | None:
        """Why `params` is outside this entry's limits, or None when every limit holds. A limited
        parameter that is missing or not an integer (a bool is not one) is outside."""
        for name, limit in self.limits.items():
            value = params.get(name)
            if type(value) is not int:
                return f"params.{name} is missing or not an integer"
            if limit.max is not None and value > limit.max:
                return f"params.{name} {value:,} > max {limit.max:,}"
            if limit.exact is not None and value != limit.exact:
                return f"params.{name} {value:,} != exact {limit.exact:,}"
        return None


class TaskScope(_Model):
    version: Annotated[int, Field(strict=True)] = SCOPE_SCHEMA_VERSION
    writes: Annotated[list[ScopeEntry], Field(max_length=MAX_ENTRIES)] = []
    # Reserved. Reads are not restricted by subject in this version, so a scope that asks for it
    # is refused (below) instead of being accepted and silently not enforced.
    read_subjects: Annotated[list[RecordId], Field(max_length=MAX_TARGETS)] | None = None

    @model_validator(mode="after")
    def _known_version(self) -> TaskScope:
        if self.version != SCOPE_SCHEMA_VERSION:
            raise ValueError(f"unsupported scope version {self.version}")
        if self.read_subjects is not None:
            raise ValueError("read_subjects is not enforced in this version, so it is refused")
        return self


def read_only_scope() -> TaskScope:
    """The scope of a task that may read and may not write anything. The explicit way to say
    "no writes" when opening a session."""
    return TaskScope(writes=[])


def parse_scope(raw: str | bytes | dict) -> TaskScope:
    """Parse scope JSON text (or an already-decoded object). Raises ScopeInvalid."""
    try:
        if isinstance(raw, dict):
            return TaskScope.model_validate(raw)
        data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        if len(data) > MAX_SCOPE_BYTES:
            raise ScopeInvalid(f"scope exceeds {MAX_SCOPE_BYTES} bytes")
        return TaskScope.model_validate(json.loads(data.decode("utf-8"),
                                                   object_pairs_hook=_reject_duplicates,
                                                   parse_constant=_reject_constant))
    except ScopeInvalid:
        raise
    except (ValidationError, ValueError, UnicodeError, RecursionError) as exc:
        raise ScopeInvalid(f"invalid task scope: {exc}") from exc


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not allowed")


def canonical_json(scope: TaskScope) -> str:
    """The one JSON text of a scope: sorted keys, no spaces, targets and entries in fixed order,
    so two scopes that mean the same thing are byte-identical."""
    data = scope.model_dump(mode="json")
    for entry in data["writes"]:
        entry["targets"] = sorted(entry["targets"])
        if not entry["evidence_refs"]:  # an unpinned entry keeps the text it had before pins
            del entry["evidence_refs"]
    data["writes"] = sorted(data["writes"], key=_dump)
    if data["read_subjects"] is not None:
        data["read_subjects"] = sorted(data["read_subjects"])
    return _dump(data)


def _dump(data: object) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def scope_sha256(scope: TaskScope) -> str:
    return hashlib.sha256(canonical_json(scope).encode("utf-8")).hexdigest()
