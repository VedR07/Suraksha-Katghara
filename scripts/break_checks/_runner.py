"""Shared runner for temporary-break checks.

A break check applies one deliberate defect at a time to the source, runs the full test suite,
and restores the file byte for byte. A check is meaningful only if every break makes at least
one test fail; a break that leaves the suite green means the tests do not cover that behaviour.

Safety: refuses to start if any target file has uncommitted changes (so a file left broken by
an interrupted run is never mistaken for the original), restores each file in a `finally`
block, and verifies every target file's sha256 at the end.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Break:
    label: str
    path: str  # relative to the repository root
    old: str  # must occur exactly once
    new: str


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _uncommitted(paths: list[Path]) -> list[str]:
    out = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        ["git", "status", "--porcelain", "--", *map(str, paths)],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


def run_breaks(breaks: list[Break]) -> int:
    paths = sorted({ROOT / b.path for b in breaks})
    dirty = _uncommitted(paths)
    if dirty:
        print("refusing to run: target files have uncommitted changes:\n  " + "\n  ".join(dirty))
        return 2
    before = {p: _digest(p) for p in paths}
    vacuous: list[str] = []
    for b in breaks:
        path = ROOT / b.path
        original = path.read_bytes()
        text = original.decode("utf-8")
        if text.count(b.old) != 1:
            print(f"\n=== {b.label} ===\nanchor not found exactly once in {b.path}")
            return 2
        try:
            path.write_bytes(text.replace(b.old, b.new).encode("utf-8"))
            run = subprocess.run(  # noqa: S603 - fixed argument list, no shell
                [sys.executable, "-m", "pytest", "-q", "--tb=no", "-rfE", "-p",
                 "no:cacheprovider"], cwd=ROOT, capture_output=True, text=True)
        finally:
            path.write_bytes(original)
        lines = run.stdout.strip().splitlines()
        failed = [ln.split(" ", 1)[1].split(" - ")[0] for ln in lines
                  if ln.startswith(("FAILED ", "ERROR "))]
        print(f"\n=== {b.label} ===\n{lines[-1] if lines else run.stderr.strip()}")
        for name in failed:
            print("  ", name)
        if run.returncode == 0:
            vacuous.append(b.label)
    restored = before == {p: _digest(p) for p in paths}
    print(f"\nrestored byte-for-byte: {restored}")
    if vacuous:
        print("BREAKS NOT CAUGHT BY ANY TEST:\n  " + "\n  ".join(vacuous))
    return 0 if restored and not vacuous else 1
