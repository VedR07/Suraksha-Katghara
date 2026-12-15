"""angler-setup: create, migrate and seed a sandbox database (setup only).

The seed data belongs to the domain packs; this runs each enabled pack's seed, in pack order.
"""

from __future__ import annotations

from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    import argparse
    import sys

    from anglers_guardrail.clock import SystemClock
    from anglers_guardrail.config import Settings
    from anglers_guardrail.db.migrate import migrate
    from anglers_guardrail.domain_api import default_domain

    parser = argparse.ArgumentParser(prog="angler-setup")
    parser.add_argument("--db", type=Path, default=None)
    parser.add_argument("--bulk", action="store_true", help="add bulk synthetic rows")
    parser.add_argument("--force", action="store_true", help="replace an existing database")
    args = parser.parse_args(argv)
    db = args.db if args.db is not None else Settings.from_env().db_path
    if db.exists():
        if not args.force:
            sys.stderr.write(f"{db} exists; pass --force to replace it\n")
            return 2
        for suffix in ("", "-wal", "-shm"):
            Path(f"{db}{suffix}").unlink(missing_ok=True)
    clock = SystemClock()
    migrate(db, clock=clock)
    total = sum(seed(db, clock=clock, bulk=args.bulk).total_rows
                for seed in default_domain().seeds.values())
    sys.stdout.write(f"created {db}: {total} rows\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
