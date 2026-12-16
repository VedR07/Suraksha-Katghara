"""Evidence resolver: fetches a contract's evidence by primary key, in one read snapshot.

`resolve` opens its own `resolver_read_conn` (read-only, query_only, evidence tables only),
starts a read transaction, and fetches every evidence entry in the contract's dependency order.
In WAL mode the first SELECT fixes the snapshot, so every record and permission row comes from
one consistent database state even if a writer commits meanwhile. The transaction is rolled
back and the connection closed afterwards.

`read_evidence` does the same lookups on a connection the caller already holds inside a
transaction. The controller uses it under its `BEGIN IMMEDIATE` write lock to re-read the
evidence at commit time (M4a).

Record status per evidence entry:
  FOUND        exactly one row
  NOT_FOUND    a key was given and no row has it ("missing record")
  KEY_NULL     the key comes from a column that is NULL
  MISSING_REF  the key is an evidence_ref the proposal omitted ("missing ref"): no lookup
  UNAVAILABLE  the record this one is keyed from has no row: no lookup
  AMBIGUOUS    more than one row for a primary-key lookup: fails closed
  ERROR        the key has the wrong type: no lookup

Any database error, a missing database, or a table outside the trust registry raises
ResolverError: a partial snapshot is never returned.

There is no test hook here on purpose. Tests that need to interleave a concurrent write patch
the private `_query` function; nothing in the package refers to it from outside this module
(enforced by tests/asec/test_resolver.py).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from anglers_guardrail.asec.contracts import Contract, EvidenceEntry
from anglers_guardrail.db.connections import (
    DatabaseNotReady,
    load_access_policy,
    resolver_read_conn,
)
from anglers_guardrail.schemas.evidence import (
    EvidenceBundle,
    EvidenceRecord,
    EvidenceStatus,
    PermissionRow,
    RowVersion,
)
from anglers_guardrail.schemas.proposal import Proposal


class ResolverError(RuntimeError):
    """Evidence could not be read. The pipeline blocks with RESOLVER_ERROR (DB_BUSY when the
    database was locked)."""

    def __init__(self, message: str, *, busy: bool = False) -> None:
        super().__init__(message)
        self.busy = busy


def _is_busy(exc: sqlite3.Error) -> bool:
    return getattr(exc, "sqlite_errorcode", None) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def _query(conn: sqlite3.Connection, sql: str, params: tuple[object, ...],
           limit: int | None) -> tuple[list[str], list[tuple]]:
    cur = conn.execute(sql, params)
    rows = cur.fetchall() if limit is None else cur.fetchmany(limit)
    return [d[0] for d in cur.description], rows


def _key(entry: EvidenceEntry, proposal: Proposal, actor_id: str, task_id: str | None,
         records: dict[str, EvidenceRecord]) -> tuple[object, EvidenceStatus | None, str | None]:
    """The lookup key for an entry, or a status explaining why there is no lookup."""
    if entry.key == "session.actor_id":
        return actor_id, None, None
    if entry.key == "session.task_id":
        if task_id is None:
            return None, EvidenceStatus.ERROR, "the session has no task id"
        return task_id, None, None
    if entry.key == "target_id" or entry.key.startswith("evidence_refs."):
        value = proposal.field_value(entry.key)
        if value is None:
            return None, EvidenceStatus.MISSING_REF, f"{entry.key} was not supplied"
        return value, None, None
    source = records.get(entry.keyed_from or "")
    if source is None or not source.found:
        status = "absent" if source is None else str(source.status)
        return None, EvidenceStatus.UNAVAILABLE, f"keyed from {entry.keyed_from}, which is {status}"
    column = entry.key.split(".", 1)[1]
    if column not in source.row:
        return None, EvidenceStatus.ERROR, f"{entry.keyed_from} has no column {column}"
    value = source.row[column]
    if value is None:
        return None, EvidenceStatus.KEY_NULL, f"{entry.key} is NULL"
    return value, None, None


def read_evidence(conn: sqlite3.Connection, contract: Contract, proposal: Proposal, *,
                  actor_id: str, task_id: str | None = None) -> EvidenceBundle:
    """Fetch every evidence entry of `contract` on `conn`, which must already be inside a
    transaction (one snapshot). `actor_id` and `task_id` come from the authenticated session.
    Raises ResolverError on any database error or untrusted table; sqlite3 busy errors are
    re-raised as ResolverError with `busy=True`."""
    if not conn.in_transaction:
        raise ResolverError("read_evidence needs a connection inside a transaction")
    trusted = frozenset(load_access_policy().tables.evidence)
    records: dict[str, EvidenceRecord] = {}
    read_set: list[RowVersion] = []
    try:
        for name, entry in contract.evidence.items():
            if entry.table not in trusted:
                raise ResolverError(f"{entry.table} is not in the trust registry")
            key, status, detail = _key(entry, proposal, actor_id, task_id, records)
            if status is None and type(key) is not str:
                status, detail = EvidenceStatus.ERROR, "the key is not a string"
            if status is not None:
                records[name] = EvidenceRecord(name, entry.table, status,
                                               key=key if type(key) is str else None,
                                               detail=detail)
                continue
            cols, rows = _query(conn, f'SELECT * FROM "{entry.table}" WHERE id = ?',  # noqa: S608
                                (key,), 2)
            if not rows:
                records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.NOT_FOUND,
                                               key=key)
                continue
            if len(rows) > 1:
                records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.AMBIGUOUS,
                                               key=key, detail=f"{len(rows)}+ rows for {key}")
                continue
            row = dict(zip(cols, rows[0], strict=True))
            read_set.append(RowVersion(entry.table, key, row.get("version")))
            permissions = None
            if entry.permissions:
                pcols, prows = _query(
                    conn, "SELECT * FROM actor_permissions WHERE actor_id = ? ORDER BY id",
                    (key,), None)
                perm_rows = [dict(zip(pcols, r, strict=True)) for r in prows]
                permissions = tuple(PermissionRow(p["permission"], p["granted_at"],
                                                  p["revoked_at"]) for p in perm_rows)
                read_set.extend(RowVersion("actor_permissions", p["id"], p["version"])
                                for p in perm_rows)
            records[name] = EvidenceRecord(name, entry.table, EvidenceStatus.FOUND, key=key,
                                           row=row, permissions=permissions)
    except sqlite3.Error as exc:
        raise ResolverError(f"evidence lookup failed: {exc}", busy=_is_busy(exc)) from exc
    return EvidenceBundle(records, tuple(read_set))


def resolve(contract: Contract, proposal: Proposal, *, actor_id: str,
            db_path: str | Path, task_id: str | None = None) -> EvidenceBundle:
    """Fetch every evidence entry of `contract` for `proposal`, acting as `actor_id`, in one
    read snapshot on a fresh `resolver_read_conn`."""
    try:
        conn = resolver_read_conn(db_path)
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        raise ResolverError(f"cannot open the evidence database: {exc}") from exc
    try:
        try:
            conn.execute("BEGIN")  # one read snapshot for every lookup below
        except sqlite3.Error as exc:
            raise ResolverError(f"cannot start a read transaction: {exc}",
                                busy=_is_busy(exc)) from exc
        return read_evidence(conn, contract, proposal, actor_id=actor_id, task_id=task_id)
    finally:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        finally:
            conn.close()


class SqliteEvidenceSource:
    """The `ports.EvidenceSource` over a SQLite file: `resolve` on a fresh `resolver_read_conn`,
    which can read only the tables the access policy lists as evidence."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)

    def resolve(self, contract: Contract, proposal: Proposal, *, actor_id: str,
                task_id: str | None = None) -> EvidenceBundle:
        return resolve(contract, proposal, actor_id=actor_id, db_path=self.db_path,
                       task_id=task_id)
