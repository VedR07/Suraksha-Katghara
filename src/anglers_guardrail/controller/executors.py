"""What an executor is: the business write of one write operation, inside the controller
transaction. The executors themselves belong to the domain packs (domains/<pack>/executors.py).

An executor never receives the proposal. It gets the evidence re-read at commit time and only
the proposal fields its WriteSpec marks as `claim` (values the contract bounds, e.g. an amount
within an approval, rather than pins to an evidence value). Every other value it writes comes
from trusted evidence. tests/pipeline/test_allow.py checks each pack's WriteSpec against its
contract: a `claim` field must be witnessed only by bounding obligations (within_amount), and a
field pinned by an equality obligation must be written from evidence.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from anglers_guardrail.schemas.evidence import EvidenceBundle
from anglers_guardrail.schemas.result import ExecutionRecord

CLAIM = "claim"


class StaleWrite(RuntimeError):
    """A conditional business UPDATE matched no row: the record changed."""


@dataclass(frozen=True)
class WriteSpec:
    """Source of every bound proposal field's value in the business write: an evidence path
    (`order.currency`) or CLAIM (the proposal's value, passed in explicitly)."""

    operation: str
    sources: Mapping[str, str]

    @property
    def claims(self) -> tuple[str, ...]:
        return tuple(f for f, s in self.sources.items() if s == CLAIM)


def evidence_value(spec: WriteSpec, field: str, evidence: EvidenceBundle,
                   claims: Mapping[str, object]) -> object:
    """The value an executor writes for `field`: from the evidence record the spec names, or the
    explicitly passed claim."""
    source = spec.sources[field]
    if source == CLAIM:
        return claims[field]
    record, _, column = source.partition(".")
    row = evidence.records[record].row
    if row is None:
        raise KeyError(f"{record} has no row")
    return row[column]


Executor = Callable[..., ExecutionRecord]
