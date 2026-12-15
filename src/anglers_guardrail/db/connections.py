"""Connection factories, each restricted by a sqlite3 authorizer built from access_policy.yaml.

Every runtime role gets its own factory. The unrestricted migration connection lives in
db/migrate.py and is never used at runtime.

Limits: the authorizer governs SQL only. Code holding a connection object can still call
set_authorizer(None), use the backup API, or open the database file directly. The trusted
service process boundary keeps connection objects out of the agent process; inside the trusted
process these are logical controls, not a hard security boundary.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, model_validator

from anglers_guardrail.db.migration_files import load_migrations, split_statements
from anglers_guardrail.domain_api import default_domain

ALL: Literal["all"] = "all"
ColumnSpec = Literal["all"] | list[str]
TableMap = dict[str, ColumnSpec]

_ALLOWED_TRANSACTIONS = frozenset({"BEGIN", "COMMIT", "ROLLBACK"})


class Role(StrEnum):
    RESOLVER_READ = "resolver_read"
    TIER0_READ = "tier0_read"
    AUDIT_READ = "audit_read"
    INTEGRITY_READ = "integrity_read"
    AUDIT_WRITER = "audit_writer"
    AUDIT_CHAIN_READ = "audit_chain_read"
    CONTROLLER = "controller"
    SCOPE_WRITER = "scope_writer"


class DatabaseNotReady(RuntimeError):
    """The database file is missing or not initialised (e.g. not in WAL mode)."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class TableSets(_Strict):
    evidence: list[str]
    untrusted: list[str]
    audit: list[str]


class RolePolicy(_Strict):
    read_only: bool
    read: TableMap = {}
    trigger_read: dict[str, TableMap] = {}
    insert: list[str] = []
    update: dict[str, list[str]] = {}
    fk_read: TableMap = {}

    @model_validator(mode="after")
    def _read_only_roles_cannot_write(self) -> RolePolicy:
        if self.read_only and (self.insert or self.update):
            raise ValueError("a read_only role cannot insert or update")
        return self


class AccessPolicy(_Strict):
    tables: TableSets
    functions: list[str]
    roles: dict[Role, RolePolicy]

    @model_validator(mode="after")
    def _known_tables_and_roles(self) -> AccessPolicy:
        known = set(self.tables.evidence) | set(self.tables.untrusted) | set(self.tables.audit)
        missing = set(Role) - set(self.roles)
        if missing:
            raise ValueError(f"no policy for roles: {sorted(missing)}")
        for role, rp in self.roles.items():
            named = (
                set(rp.read)
                | set(rp.insert)
                | set(rp.update)
                | set(rp.fk_read)
                | {t for m in rp.trigger_read.values() for t in m}
            )
            unknown = named - known
            if unknown:
                raise ValueError(f"role {role}: unknown tables {sorted(unknown)}")
        return self


@cache
def load_access_policy() -> AccessPolicy:
    """The access policy of the enabled domain: the core's part merged with each pack's."""
    return AccessPolicy.model_validate(default_domain().access)


def _allows(table_map: TableMap, table: str | None, column: str | None) -> bool:
    if table is None or table not in table_map:
        return False
    spec = table_map[table]
    if spec == ALL or column == "":  # "" = row access with no column, e.g. count(*)
        return True
    return column in spec


def build_authorizer(policy: RolePolicy, functions: frozenset[str]):
    """Return a default-deny authorizer callback for one role. Denials are DENY, never IGNORE.

    SELECT is allowed only for roles with a `read` map (or inside a scoped trigger). `fk_read`
    columns may be read but do not grant SELECT, so for a role without `read` they are only
    reachable through SQLite's own foreign-key checks.
    """
    read: TableMap = dict(policy.read)
    can_select = bool(read)
    fk_read: TableMap = dict(policy.fk_read)
    insert = frozenset(policy.insert)
    update = {t: frozenset(c) for t, c in policy.update.items()}
    trigger_read = policy.trigger_read

    def authorize(action: int, arg1: str | None, arg2: str | None, db: str | None,
                  source: str | None) -> int:
        try:
            if db not in (None, "main"):
                return sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_SELECT:
                return sqlite3.SQLITE_OK if (can_select or source in trigger_read) \
                    else sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_READ:
                if source in trigger_read and _allows(trigger_read[source], arg1, arg2):
                    return sqlite3.SQLITE_OK
                if source is None and _allows(fk_read, arg1, arg2) and arg2 != "":
                    return sqlite3.SQLITE_OK
                return sqlite3.SQLITE_OK if _allows(read, arg1, arg2) else sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_INSERT:
                return sqlite3.SQLITE_OK if arg1 in insert else sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_UPDATE:
                ok = arg1 in update and arg2 in update[arg1]
                return sqlite3.SQLITE_OK if ok else sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_TRANSACTION:
                return sqlite3.SQLITE_OK if arg1 in _ALLOWED_TRANSACTIONS else sqlite3.SQLITE_DENY
            if action == sqlite3.SQLITE_FUNCTION:
                ok = arg2 is not None and arg2.lower() in functions
                return sqlite3.SQLITE_OK if ok else sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_DENY
        except Exception:  # an authorizer bug must fail closed
            return sqlite3.SQLITE_DENY

    return authorize


def open_connection(
    role: Role,
    db_path: str | Path,
    *,
    busy_timeout_s: float = 5.0,
) -> sqlite3.Connection:
    """Open a connection for `role`. Never creates a database file."""
    access = load_access_policy()
    policy = access.roles[role]
    path = Path(db_path).resolve()
    if not path.is_file():
        raise DatabaseNotReady(f"database file does not exist: {path}")
    mode = "ro" if policy.read_only else "rw"
    conn = sqlite3.connect(
        f"{path.as_uri()}?mode={mode}", uri=True, timeout=busy_timeout_s, isolation_level=None
    )
    try:
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA foreign_keys = ON")
        if policy.read_only:
            conn.execute("PRAGMA query_only = ON")
        else:
            conn.execute("PRAGMA synchronous = FULL")
        journal = conn.execute("PRAGMA journal_mode").fetchone()[0]
        if journal != "wal":
            raise DatabaseNotReady(f"database is not in WAL mode (journal_mode={journal})")
        conn.set_authorizer(build_authorizer(policy, frozenset(access.functions)))
    except BaseException:
        conn.close()
        raise
    return conn


def resolver_read_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    return open_connection(Role.RESOLVER_READ, db_path, **kw)


def tier0_read_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    return open_connection(Role.TIER0_READ, db_path, **kw)


def audit_read_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    return open_connection(Role.AUDIT_READ, db_path, **kw)


def integrity_read_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    return open_connection(Role.INTEGRITY_READ, db_path, **kw)


def audit_writer_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    return open_connection(Role.AUDIT_WRITER, db_path, **kw)


def audit_chain_read_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    return open_connection(Role.AUDIT_CHAIN_READ, db_path, **kw)


def controller_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    return open_connection(Role.CONTROLLER, db_path, **kw)


def scope_writer_conn(db_path: str | Path, **kw) -> sqlite3.Connection:
    """Insert-only on task_scopes. Used by the trusted code that opens a task, never by the
    agent process."""
    return open_connection(Role.SCOPE_WRITER, db_path, **kw)


# ─────────────────────────────── Schema catalog ────────────────────────────────────────────


@dataclass(frozen=True)
class ColumnInfo:
    name: str
    type: str  # declared type of a STRICT column: INTEGER, TEXT, ...
    not_null: bool
    primary_key: bool


@dataclass(frozen=True)
class SchemaCatalog:
    """Tables and columns of the packaged schema. Data only; holds no connection."""

    tables: dict[str, dict[str, ColumnInfo]]

    def column(self, table: str, column: str) -> ColumnInfo | None:
        return self.tables.get(table, {}).get(column)


@cache
def schema_catalog() -> SchemaCatalog:
    """Build the schema from the packaged migrations in a private in-memory database and read
    its tables and columns. Lets the contract loader check every column it names against the
    real schema, so contracts cannot drift from the migrations."""
    conn = sqlite3.connect(":memory:", isolation_level=None)
    try:
        for migration in load_migrations():
            for statement in split_statements(migration.sql):
                conn.execute(statement)
        names = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )]
        tables: dict[str, dict[str, ColumnInfo]] = {}
        for name in names:
            cols = conn.execute("SELECT name, type, \"notnull\", pk FROM pragma_table_info(?)",
                                (name,)).fetchall()
            tables[name] = {c[0]: ColumnInfo(c[0], c[1].upper(), bool(c[2]), bool(c[3]))
                            for c in cols}
        return SchemaCatalog(tables)
    finally:
        conn.close()
