"""Packaged migration files: loading, checksums and statement splitting.

Pure file handling, with no database connection. Used by the migration runner (db/migrate.py)
and by the schema catalog (db/connections.py), which builds the schema in memory.
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from importlib.resources.abc import Traversable

_NAME_RE = re.compile(r"(?P<version>\d{3})_(?P<name>[a-z0-9_]+)\.sql")


class MigrationError(RuntimeError):
    """A migration is missing, out of order, unknown or was changed after being applied."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str
    sha256: str


def load_migrations(directories: Sequence[Traversable] | None = None) -> list[Migration]:
    """Load the migrations of the core and of each pack (default: the enabled domain's), as one
    sequence numbered 1..N without gaps or repeats."""
    if directories is None:
        from anglers_guardrail.domain_api import default_domain

        directories = default_domain().migration_dirs
    found: list[Migration] = []
    for entry in (e for d in directories for e in d.iterdir()):
        if not entry.name.endswith(".sql"):
            continue
        m = _NAME_RE.fullmatch(entry.name)
        if m is None:
            raise MigrationError(f"bad migration file name: {entry.name}")
        sql = entry.read_text("utf-8").replace("\r\n", "\n")
        digest = hashlib.sha256(sql.encode("utf-8")).hexdigest()
        found.append(Migration(int(m["version"]), m["name"], sql, digest))
    found.sort(key=lambda mig: mig.version)
    if [mig.version for mig in found] != list(range(1, len(found) + 1)):
        raise MigrationError(f"migrations must be numbered 1..N: {[m.version for m in found]}")
    return found


def split_statements(sql: str) -> list[str]:
    """Split a script into complete statements (trigger bodies stay intact)."""
    statements: list[str] = []
    buf = ""
    for line in sql.splitlines(keepends=True):
        buf += line
        if sqlite3.complete_statement(buf):
            if buf.strip():
                statements.append(buf.strip())
            buf = ""
    leftover = "\n".join(
        ln for ln in buf.splitlines() if ln.strip() and not ln.strip().startswith("--")
    )
    if leftover:
        raise MigrationError(f"incomplete SQL statement at end of script: {leftover[:80]!r}")
    return statements
