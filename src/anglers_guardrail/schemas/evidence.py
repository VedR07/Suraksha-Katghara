"""Evidence records as the resolver hands them to the engine.

An `EvidenceRecord` is one named evidence entry of a contract: the row fetched by primary key
(with its version, as a column of the row), or the reason there is no row. Records are immutable
so a predicate cannot change the evidence another predicate sees.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType


class EvidenceStatus(StrEnum):
    FOUND = "found"  # exactly one row for the key
    NOT_FOUND = "not_found"  # a key was given and no row has it
    KEY_NULL = "key_null"  # the key comes from a column that is NULL
    MISSING_REF = "missing_ref"  # the key is an evidence_ref the proposal omitted
    UNAVAILABLE = "unavailable"  # a record this one is keyed from has no row
    AMBIGUOUS = "ambiguous"  # more than one row for a primary-key lookup (fails closed)
    ERROR = "error"  # the key has the wrong type, or the row cannot be read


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


@dataclass(frozen=True)
class RowVersion:
    """One row the resolver read, with the version it saw (None for append-only tables that
    have no version column). The M4 controller rechecks every entry before committing."""

    table: str
    id: str
    version: int | None


def _scalar(value: object) -> object:
    if value is None or type(value) in (int, str):
        return value
    raise ValueError(f"evidence values must be int, str or null, not {type(value).__name__}")


@dataclass(frozen=True)
class EvidenceBundle:
    """Everything the resolver read for one proposal, from one read snapshot."""

    records: Mapping[str, EvidenceRecord]  # in resolution order
    read_set: tuple[RowVersion, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.records, MappingProxyType):
            object.__setattr__(self, "records", MappingProxyType(dict(self.records)))
        object.__setattr__(self, "read_set", tuple(self.read_set))

    def to_json(self) -> dict[str, object]:
        """Exact, JSON-safe snapshot (audit row, replay)."""
        return {
            "records": [
                {
                    "name": r.name, "table": r.table, "status": str(r.status), "key": r.key,
                    "row": None if r.row is None else {k: _scalar(v) for k, v in r.row.items()},
                    "permissions": None if r.permissions is None else [
                        [p.permission, _scalar(p.granted_at), _scalar(p.revoked_at)]
                        for p in r.permissions],
                    "detail": r.detail,
                }
                for r in self.records.values()
            ],
            "read_set": [[v.table, v.id, v.version] for v in self.read_set],
        }

    @classmethod
    def from_json(cls, data: Mapping[str, object]) -> EvidenceBundle:
        """Rebuild a bundle from `to_json` output (e.g. for replay). Strict: anything that
        `to_json` could not have produced raises ValueError."""
        if set(data) != {"records", "read_set"}:
            raise ValueError("bad evidence bundle keys")
        records: dict[str, EvidenceRecord] = {}
        for item in data["records"]:  # type: ignore[union-attr]
            if set(item) != {"name", "table", "status", "key", "row", "permissions", "detail"}:
                raise ValueError("bad evidence record keys")
            row = item["row"]
            perms = item["permissions"]
            record = EvidenceRecord(
                name=item["name"], table=item["table"], status=EvidenceStatus(item["status"]),
                key=item["key"],
                row=None if row is None else {k: _scalar(v) for k, v in row.items()},
                permissions=None if perms is None else tuple(
                    PermissionRow(p[0], _scalar(p[1]), _scalar(p[2])) for p in perms),
                detail=item["detail"],
            )
            if record.name in records:
                raise ValueError(f"duplicate evidence record {record.name}")
            records[record.name] = record
        read_set = tuple(RowVersion(t, i, v) for t, i, v in data["read_set"])  # type: ignore[union-attr]
        return cls(records, read_set)

    def dumps(self) -> str:
        return json.dumps(self.to_json(), sort_keys=True, ensure_ascii=False)
