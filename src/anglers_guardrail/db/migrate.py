"""Numbered SQL migration runner.

Owns the only unrestricted connection (`migration_conn`). It is used by setup, seed and the reset
CLI only, never by the runtime pipeline (enforced by an import-boundary test).
"""

from __future__ import annotations

import hashlib
import re
import sqlite3
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

from anglers_guardrail.clock import Clock, to_ts

_NAME_RE = re.compile(r"(?P<version>\d{3})_(?P<name>[a-z0-9_]+)\.sql")

_BOOTSTRAP = """
CREATE TABLE IF NOT EXISTS schema_migrations (
  version     INTEGER PRIMARY KEY,
  name        TEXT NOT NULL,
  sha256      TEXT NOT NULL CHECK (length(sha256) = 64),
  applied_at  TEXT NOT NULL
) STRICT
"""


class MigrationError(RuntimeError):
    """A migration is missing, out of order, unknown or was changed after being applied."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str
    sha256: str


def load_migrations() -> list[Migration]:
    """Load packaged migrations, checking they are numbered 1..N without gaps."""
    found: list[Migration] = []
    for entry in files("anglers_guardrail.db.migrations").iterdir():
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


def migration_conn(db_path: str | Path, *, busy_timeout_s: float = 5.0) -> sqlite3.Connection:
    """Unrestricted read-write connection that switches the database to WAL mode.

    Setup, seed and reset only. Never used by the runtime pipeline.
    """
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=busy_timeout_s, isolation_level=None)
    try:
        conn.execute("PRAGMA trusted_schema = OFF")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = FULL")
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if mode != "wal":
            raise MigrationError(f"could not enable WAL mode (journal_mode={mode})")
    except BaseException:
        conn.close()
        raise
    return conn


def migrate(db_path: str | Path, *, clock: Clock) -> list[int]:
    """Apply pending migrations, each in its own transaction. Returns versions applied."""
    migrations = load_migrations()
    conn = migration_conn(db_path)
    try:
        conn.execute(_BOOTSTRAP)
        applied = {
            v: digest for v, digest in conn.execute("SELECT version, sha256 FROM schema_migrations")
        }
        unknown = set(applied) - {m.version for m in migrations}
        if unknown:
            raise MigrationError(f"database has unknown migrations: {sorted(unknown)}")
        newly_applied: list[int] = []
        for mig in migrations:
            if mig.version in applied:
                if applied[mig.version] != mig.sha256:
                    raise MigrationError(
                        f"migration {mig.version:03d}_{mig.name} changed after it was applied"
                    )
                continue
            conn.execute("BEGIN IMMEDIATE")
            try:
                for statement in split_statements(mig.sql):
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, sha256, applied_at) "
                    "VALUES (?, ?, ?, ?)",
                    (mig.version, mig.name, mig.sha256, to_ts(clock.now())),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            newly_applied.append(mig.version)
        return newly_applied
    finally:
        conn.close()
