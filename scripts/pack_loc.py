"""How much code a domain pack is, measured from the files (nothing typed by hand).

    uv run python scripts/pack_loc.py [pack ...]

For each pack under src/anglers_guardrail/domains/, counts the lines of its Python, YAML (contracts
and policies) and SQL (migrations), split into

  lines  every physical line
  code   lines that are neither blank nor a comment-only line

and shows the seed data (synthetic fixture rows, which a real deployment replaces) on its own row.
The same count is given for the core (everything under src/anglers_guardrail except domains/), to
show what a new pack did not have to touch: the `core changes` line prints `git diff --stat`
against main for it.
"""

from __future__ import annotations

import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src" / "anglers_guardrail"
COMMENT = {".py": "#", ".yaml": "#", ".sql": "--"}


def count(path: Path) -> tuple[int, int]:
    lines = path.read_text("utf-8").splitlines()
    mark = COMMENT[path.suffix]
    code = [ln for ln in lines if ln.strip() and not ln.strip().startswith(mark)]
    return len(lines), len(code)


def measure(files: list[Path]) -> dict[str, tuple[int, int]]:
    by_kind: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for f in files:
        lines, code = count(f)
        kind = by_kind[f.suffix]
        kind[0] += 1
        kind[1] += lines
        kind[2] += code
    return {k: (v[1], v[2]) for k, v in by_kind.items()}


def pack_files(pack: Path) -> list[Path]:
    return sorted(f for f in pack.rglob("*")
                  if f.suffix in COMMENT and "__pycache__" not in f.parts)


def report(name: str, files: list[Path]) -> tuple[int, int]:
    seed = [f for f in files if f.name == "seed.py"]
    rest = [f for f in files if f.name != "seed.py"]
    print(f"\n{name}  ({len(files)} files)")
    print(f"  {'':22}{'lines':>8}{'code':>8}")
    total = [0, 0]
    for label, group in (("logic", rest), ("seed data", seed)):
        for kind, (lines, code) in sorted(measure(group).items()):
            print(f"  {label + ' ' + kind:22}{lines:>8}{code:>8}")
            total[0] += lines
            total[1] += code
    print(f"  {'total':22}{total[0]:>8}{total[1]:>8}")
    without = [0, 0]
    for lines, code in measure(rest).values():
        without[0] += lines
        without[1] += code
    print(f"  {'total without seed':22}{without[0]:>8}{without[1]:>8}")
    return total[0], total[1]


def main(argv: list[str]) -> int:
    packs = sorted(p for p in (SRC / "domains").iterdir() if p.is_dir() and p.name != "__pycache__")
    wanted = set(argv)
    for pack in packs:
        if wanted and pack.name not in wanted:
            continue
        report(f"pack: {pack.name}", pack_files(pack))
    core = sorted(f for f in SRC.rglob("*") if f.suffix in COMMENT and "__pycache__" not in f.parts
                  and "domains" not in f.relative_to(SRC).parts[:1])
    report("core (for comparison)", core)
    diff = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        ["git", "diff", "--stat", "main", "--", "src/anglers_guardrail",  # noqa: S607
         ":!src/anglers_guardrail/domains"],
        cwd=ROOT, capture_output=True, text=True, check=False)
    print("\ncore changes against main (git diff --stat, domains/ excluded):")
    print(diff.stdout.rstrip() or "  none")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
