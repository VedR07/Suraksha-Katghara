"""Strict proposal model: {op, target_id, params, evidence_refs}.

Parsing has three stages, each with its own reason code (all of which the router blocks):

0. Raw text  -> PROPOSAL_MALFORMED: at most 65,536 bytes of UTF-8 JSON, one top-level object,
   no duplicate keys at any depth (json would otherwise keep the last one silently), no NaN or
   Infinity.
1. Envelope  -> SCHEMA_INVALID: exactly the four keys, no `actor` or any other key; op and
   target_id well formed. A well-formed op with no registered spec -> UNKNOWN_OPERATION.
2. Operation -> SCHEMA_INVALID: target prefix, then the op's strict params and refs models.

An omitted or null evidence ref is not an error here: it is listed in `missing_refs`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.schemas.operations import (
    OpName,
    OpSpec,
    RecordId,
    StrictModel,
)

MAX_PROPOSAL_BYTES = 65_536  # same cap as pipeline_runs.proposal_raw

MALFORMED = "PROPOSAL_MALFORMED"
SCHEMA_INVALID = "SCHEMA_INVALID"
UNKNOWN_OPERATION = "UNKNOWN_OPERATION"


class ProposalRejected(ValueError):
    """The proposal cannot be parsed. Carries a reason code for the audit row."""

    def __init__(self, reason_code: str, message: str,
                 errors: tuple[dict[str, Any], ...] = ()) -> None:
        super().__init__(f"{reason_code}: {message}")
        self.reason_code = reason_code
        self.message = message
        self.errors = errors


class ProposalEnvelope(StrictModel):
    op: OpName
    target_id: RecordId
    params: dict[str, object]
    evidence_refs: dict[str, object]


@dataclass(frozen=True)
class Proposal:
    op: str
    target_id: str
    params: StrictModel
    evidence_refs: StrictModel
    missing_refs: frozenset[str]

    def field_value(self, path: str) -> object:
        """Value of a proposal path: target_id, params.<f> or evidence_refs.<f>."""
        if path == "target_id":
            return self.target_id
        root, _, name = path.partition(".")
        if root == "params" and name in type(self.params).model_fields:
            return getattr(self.params, name)
        if root == "evidence_refs" and name in type(self.evidence_refs).model_fields:
            return getattr(self.evidence_refs, name)
        raise KeyError(path)

    def to_dict(self) -> dict[str, object]:
        return {
            "op": self.op,
            "target_id": self.target_id,
            "params": self.params.model_dump(),
            "evidence_refs": {k: v for k, v in self.evidence_refs.model_dump().items()
                              if v is not None},
        }


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not allowed")


def _errors(exc: ValidationError) -> tuple[dict[str, Any], ...]:
    return tuple(
        {"loc": list(e["loc"]), "type": e["type"], "msg": e["msg"]}
        for e in exc.errors(include_url=False, include_context=False, include_input=False)
    )


def _decode(raw: str | bytes) -> Any:
    try:
        data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    except UnicodeEncodeError as exc:
        raise ProposalRejected(MALFORMED, "text is not valid Unicode") from exc
    if len(data) > MAX_PROPOSAL_BYTES:
        raise ProposalRejected(MALFORMED, f"proposal exceeds {MAX_PROPOSAL_BYTES} bytes")
    try:
        text = data.decode("utf-8")
        return json.loads(text, object_pairs_hook=_reject_duplicates,
                          parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProposalRejected(MALFORMED, f"not valid JSON: {exc}") from exc


def parse_proposal(raw: str | bytes, *,
                   registry: dict[str, OpSpec] | None = None) -> Proposal:
    """Parse untrusted proposal text. Raises ProposalRejected; never coerces a value."""
    ops = default_domain().operations if registry is None else registry
    data = _decode(raw)
    if not isinstance(data, dict):
        raise ProposalRejected(MALFORMED, "top level must be a JSON object")
    try:
        envelope = ProposalEnvelope.model_validate(data)
    except ValidationError as exc:
        raise ProposalRejected(SCHEMA_INVALID, "proposal envelope is invalid",
                               _errors(exc)) from exc
    spec = ops.get(envelope.op)
    if spec is None:
        raise ProposalRejected(UNKNOWN_OPERATION, f"unknown operation {envelope.op!r}")
    if not envelope.target_id.startswith(f"{spec.target_prefix}-"):
        raise ProposalRejected(
            SCHEMA_INVALID, f"target_id for {spec.name} must be a {spec.target_prefix}- id")
    try:
        params = spec.params_model.model_validate(envelope.params)
        refs = spec.refs_model.model_validate(envelope.evidence_refs)
    except ValidationError as exc:
        raise ProposalRejected(SCHEMA_INVALID, f"invalid params or evidence_refs for {spec.name}",
                               _errors(exc)) from exc
    missing = frozenset(name for name in type(refs).model_fields if getattr(refs, name) is None)
    return Proposal(envelope.op, envelope.target_id, params, refs, missing)
