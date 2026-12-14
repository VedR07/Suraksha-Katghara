"""Lines of code added per action, from the M5 commits.

    uv run scripts/measure_action_cost.py

Counting method: for each commit, `git diff --no-renames -U0 <commit>^ <commit>`; an added line
counts if it is not blank and is not only a comment (`#`, or `--` in SQL). Docstrings count.
Lines are attributed to a category by file path. These are lines shipped in the commit, not
effort: the address contract and many of its tests were already written (as fixtures) in M2.
"""

from __future__ import annotations

import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = "src/anglers_guardrail/"
COMMITS = {"A": "address action", "B": "read path (once)", "C": "three reads",
           "D": "wrap-up"}
CATEGORIES = ["contract YAML", "executor / query", "schemas", "risk policy", "new predicates",
              "schema migration", "integrity check", "other source", "tests"]


def category(path: str) -> str | None:
    if path.startswith("tests/"):
        return "tests"
    if not path.startswith(SRC):
        return None  # docs, scripts, demo files
    name = path.removeprefix(SRC)
    if name.startswith("contracts/"):
        return "contract YAML"
    if name.startswith("db/migrations/"):
        return "schema migration"
    return {"controller/executors.py": "executor / query", "reads/tier0.py": "executor / query",
            "schemas/operations.py": "schemas", "risk/policy.yaml": "risk policy",
            "asec/predicates.py": "new predicates",
            "audit/integrity.py": "integrity check"}.get(name, "other source")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True,  # noqa: S603, S607
                          text=True, encoding="utf-8").stdout


def is_code(path: str, line: str) -> bool:
    text = line.strip()
    return bool(text) and not text.startswith("--" if path.endswith(".sql") else "#")


def added(commit: str) -> tuple[Counter, dict[str, int]]:
    by_category: Counter = Counter()
    by_file: dict[str, int] = {}
    path, in_hunk = "", False
    for line in git("diff", "--no-renames", "-U0", f"{commit}^", commit).splitlines():
        if line.startswith("diff --git "):
            path, in_hunk = line.split(" b/", 1)[1], False
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and line.startswith("+") and is_code(path, line[1:]):
            kind = category(path)
            if kind is not None:
                by_category[kind] += 1
                by_file[path] = by_file.get(path, 0) + 1
    return by_category, by_file


def main() -> int:
    log = [ln.split(" ", 1) for ln in git("log", "--format=%h %s").splitlines()]
    found = {}
    for key in COMMITS:
        match = [sha for sha, subject in log if subject.startswith(f"M5-{key}:")]
        if len(match) != 1:
            sys.stderr.write(f"expected one commit M5-{key}:, found {len(match)}\n")
            return 2
        found[key] = match[0]
    results = {key: added(sha) for key, sha in found.items()}
    heads = [f"{key} {found[key]}" for key in COMMITS]
    print(f"{'added lines':<18}" + "".join(f"{h:>14}" for h in heads))
    for kind in CATEGORIES:
        print(f"{kind:<18}" + "".join(f"{results[k][0][kind]:>14}" for k in COMMITS))
    print(f"{'total':<18}" + "".join(f"{sum(results[k][0].values()):>14}" for k in COMMITS))
    print("\n" + "; ".join(f"{k} = {v}" for k, v in COMMITS.items()))
    for key in ("A", "C"):
        print(f"\ncommit {key}, per file:")
        for path, n in sorted(results[key][1].items()):
            print(f"  {n:>4}  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
