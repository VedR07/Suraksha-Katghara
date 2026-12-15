"""Replay every decision in a directory of databases made by an older version of the code.

    uv run python scripts/replay_dir.py var/m77/m76dbs

Each database is copied first and the copy is migrated to the current schema (the original is
never opened for writing), then every decision in it is replayed under the current code. Used
to show that decisions made before a change still reproduce after it: the databases come from
running scripts/differential.py (with its --keep-dbs variant) on the older commit.
"""

from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
from collections import Counter
from pathlib import Path

from anglers_guardrail.audit.replay import replay
from anglers_guardrail.clock import SystemClock
from anglers_guardrail.db.migrate import migrate


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        sys.stderr.write("usage: replay_dir.py DIRECTORY\n")
        return 2
    work = Path(tempfile.mkdtemp())
    total: Counter[str] = Counter()
    versions: Counter[int] = Counter()
    for source in sorted(Path(argv[0]).glob("*.db")):
        copy = work / source.name
        shutil.copyfile(source, copy)
        applied = migrate(copy, clock=SystemClock())
        conn = sqlite3.connect(f"{copy.as_uri()}?mode=ro", uri=True)
        try:
            ids = [r[0] for r in conn.execute("SELECT decision_id FROM decisions ORDER BY rowid")]
            versions.update(r[0] for r in conn.execute("SELECT core_rules_version FROM decisions"))
        finally:
            conn.close()
        statuses = Counter(replay(copy, d).status for d in ids)
        total.update(statuses)
        print(f"{source.name:<18} migrated {applied}  decisions {len(ids):>3}  "
              + ", ".join(f"{k} {v}" for k, v in sorted(statuses.items())))
    shutil.rmtree(work, ignore_errors=True)
    print(f"total decisions {sum(total.values())}: "
          + ", ".join(f"{k} {v}" for k, v in sorted(total.items()))
          + f"; core_rules_version of the stored decisions: {dict(versions)}")
    return 0 if set(total) <= {"REPRODUCED"} else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
