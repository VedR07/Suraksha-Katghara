"""Replay a fixed sample of stored decisions from the experiment databases.

    uv run python scripts/replay_sample.py > var/replay_sample_before.txt

For every (final verdict, reason code) found in the databases under var/ (or the directory
given as the first argument), up to PER_CODE decisions are chosen in sorted (database path, decision id) order, so the same databases give the same
sample. Each database is copied and migrated first (the originals are never touched), then each
chosen decision is replayed and every check is printed. Run it before and after a refactor and
compare the two outputs byte for byte: stored decisions must still replay the same way.
"""

from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

from anglers_guardrail.audit.replay import replay
from anglers_guardrail.clock import SystemClock
from anglers_guardrail.db.migrate import migrate

PER_CODE = 5
ROOT = Path(__file__).resolve().parents[1]


def stored(db: Path) -> list[tuple[str, str, str]]:
    conn = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        return conn.execute("SELECT decision_id, final_verdict, reason_code FROM decisions "
                            "ORDER BY decision_id").fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def main() -> int:
    base = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "var"
    dbs = sorted(base.rglob("*.db"))
    chosen: dict[tuple[str, str], list[tuple[Path, str]]] = {}
    for db in dbs:
        for decision_id, verdict, code in stored(db):
            picked = chosen.setdefault((verdict, code), [])
            if len(picked) < PER_CODE:
                picked.append((db, decision_id))
    work = Path(tempfile.mkdtemp())
    copies: dict[Path, Path] = {}
    total = 0
    mismatches = 0
    print(f"databases scanned: {len(dbs)}")
    for (verdict, code), picks in sorted(chosen.items()):
        print(f"\n== {verdict} {code}: {len(picks)} sampled")
        for db, decision_id in picks:
            if db not in copies:
                copies[db] = work / f"{len(copies)}.db"
                shutil.copy(db, copies[db])
                migrate(copies[db], clock=SystemClock())
            report = replay(copies[db], decision_id)
            total += 1
            mismatches += report.status != "REPRODUCED"
            print(f"{db.relative_to(base).as_posix()} {decision_id} {report.status}")
            for name, stored_value, replayed, ok in report.checks:
                print(f"    {'ok' if ok else 'MISMATCH'} {name} stored={stored_value!r} "
                      f"replayed={replayed!r}")
            for note in report.notes:
                print(f"    note: {note}")
    print(f"\nreplayed {total}, not reproduced {mismatches}")
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
