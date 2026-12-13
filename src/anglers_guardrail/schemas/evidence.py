"""Evidence records as the resolver hands them to the engine.

An `EvidenceRecord` is one named evidence entry of a contract: the row fetched by primary key
(with its version, as a column of the row), or the reason there is no row. Records are immutable
so a predicate cannot change the evidence another predicate sees.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType


class EvidenceStatus(StrEnum):
    FOUND = "found"  # exactly one row for the key
    NOT_FOUND = "not_found"  # a key was given and no row has it
    KEY_NULL = "key_null"  # the key comes from a column that is NULL
    MISSING_REF = "missing_ref"  # the key is an evidence_ref the proposal omitted
    UNAVAILABLE = "unavailable"  # a record this one is keyed from was not found, or a DB error


@dataclass(frozen=True)
class PermissionRow:
    permission: str
    granted_at: object  # str from the DB; typed loosely so bad data stays UNDECIDABLE
    revoked_at: object


@dataclass(frozen=True)
class EvidenceRecord:
    name: str
    table: str
    status: EvidenceStatus
    key: str | None = None
    row: Mapping[str, object] | None = None
    # Loaded only for entries declared with `permissions: true` (actors).
    permissions: tuple[PermissionRow, ...] | None = None
    detail: str | None = field(default=None, compare=False)

    def __post_init__(self) -> None:
        if self.row is not None and not isinstance(self.row, MappingProxyType):
            object.__setattr__(self, "row", MappingProxyType(dict(self.row)))
        if self.permissions is not None:
            object.__setattr__(self, "permissions", tuple(self.permissions))

    @property
    def found(self) -> bool:
        return self.status is EvidenceStatus.FOUND and self.row is not None

    def summary(self) -> dict[str, object]:
        """JSON-safe view used in predicate results: the record's identity, not its contents."""
        out: dict[str, object] = {"record": self.name, "table": self.table,
                                  "status": str(self.status), "key": self.key}
        if self.row is not None and "version" in self.row:
            out["version"] = self.row["version"]
        return out
