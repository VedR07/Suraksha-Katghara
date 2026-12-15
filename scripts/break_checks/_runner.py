"""Shared runner for temporary-break checks.

A break check applies one deliberate defect at a time to the source, runs tests, and restores
the file byte for byte. A check is meaningful only if every break makes at least one test fail;
a break that leaves the suite green means the tests do not cover that behaviour.

One failing test is enough, so pytest stops at the first (`-x`). Each break may name the tests
most likely to catch it; those run first, and the full suite runs only if none of them fails.

A break counts as caught only if (a) pytest names a failing test and (b) that test passes again
once the file is restored. (b) keeps a flaky test, a failure that was already there, or a broken
pytest command line from being counted as a catch.

Safety: refuses to start if any target file has uncommitted changes (so a file left broken by
an interrupted run is never mistaken for the original), restores each file in a `finally`
block, and verifies every target file's sha256 at the end.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Break:
    label: str
    path: str  # relative to the repository root
    old: str  # must occur exactly once
    new: str
    tests: tuple[str, ...] = ()  # tried first; empty means go straight to the full suite


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _uncommitted(paths: list[Path]) -> list[str]:
    out = subprocess.run(  # noqa: S603 - fixed argument list, no shell
        ["git", "status", "--porcelain", "--", *map(str, paths)],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


def _write(path: Path, data: bytes) -> None:
    """Write a source file and drop its bytecode. Python reuses a .pyc when the source's size
    and whole-second mtime match, which can happen when breaks follow each other quickly."""
    path.write_bytes(data)
    for stale in (path.parent / "__pycache__").glob(f"{path.stem}.*.pyc"):
        stale.unlink(missing_ok=True)


def _pytest(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argument list, no shell
        [sys.executable, "-m", "pytest", "-q", "--tb=no", "-rfE", *args],
        cwd=ROOT, capture_output=True, text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})


def _failed(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line.split(" ", 1)[1].split(" - ")[0] for line in run.stdout.splitlines()
            if line.startswith(("FAILED ", "ERROR "))]


def _summary(run: subprocess.CompletedProcess[str]) -> str:
    lines = (run.stdout.strip() or run.stderr.strip()).splitlines()
    return lines[-1] if lines else f"pytest exited {run.returncode}"


def anchor_problems(breaks: list[Break], root: Path = ROOT) -> list[str]:
    """One line for every break whose `old` text is not in its file exactly once (or whose file
    is missing). Reads only; nothing is written. An empty list means every break can be applied."""
    problems = []
    for b in breaks:
        path = root / b.path
        if not path.is_file():
            problems.append(f"{b.label}: {b.path} does not exist")
            continue
        found = path.read_bytes().decode("utf-8").count(b.old)
        if found != 1:
            problems.append(f"{b.label}: target text occurs {found} times in {b.path}, "
                            "expected exactly once")
    return problems


def run_breaks(breaks: list[Break]) -> int:
    started = time.monotonic()
    problems = anchor_problems(breaks)
    if problems:
        print("refusing to run: the source no longer matches these breaks, so they would test "
              "nothing (update their target text):\n  " + "\n  ".join(problems))
        return 2
    paths = sorted({ROOT / b.path for b in breaks})
    dirty = _uncommitted(paths)
    if dirty:
        print("refusing to run: target files have uncommitted changes:\n  " + "\n  ".join(dirty))
        return 2
    missing = sorted({t for b in breaks for t in b.tests if not (ROOT / t).exists()})
    if missing:
        print("refusing to run: named tests do not exist:\n  " + "\n  ".join(missing))
        return 2
    before = {p: _digest(p) for p in paths}
    vacuous: list[str] = []
    with tempfile.TemporaryDirectory() as cache:  # --ff history, kept out of the repository
        stop_early = ["-x", "--ff", "-o", f"cache_dir={cache}"]
        for b in breaks:
            path = ROOT / b.path
            original = path.read_bytes()
            text = original.decode("utf-8")
            if text.count(b.old) != 1:
                print(f"\n=== {b.label} ===\nanchor not found exactly once in {b.path}")
                return 2
            clock = time.monotonic()
            try:
                _write(path, text.replace(b.old, b.new).encode("utf-8"))
                scope = " ".join(b.tests)
                run = _pytest([*stop_early, *b.tests])
                if b.tests and not _failed(run):
                    scope = f"full suite, nothing failed in {scope}"
                    run = _pytest(stop_early)
            finally:
                _write(path, original)
            failed = _failed(run)
            print(f"\n=== {b.label} ===\n{_summary(run)}")
            for name in failed:
                print("  ", name)
            if not failed:
                vacuous.append(b.label)
            else:
                again = _pytest(["-p", "no:cacheprovider", *failed])
                if again.returncode != 0:
                    print(f"   NOT PROVEN, still failing after restore: {_summary(again)}")
                    vacuous.append(b.label)
            print(f"   [{scope or 'full suite'}; {time.monotonic() - clock:.0f}s]", flush=True)
    restored = before == {p: _digest(p) for p in paths}
    print(f"\nrestored byte-for-byte: {restored}")
    print(f"{len(breaks) - len(vacuous)}/{len(breaks)} breaks caught in "
          f"{time.monotonic() - started:.0f}s")
    if vacuous:
        print("BREAKS NOT CAUGHT BY ANY TEST:\n  " + "\n  ".join(vacuous))
    return 0 if restored and not vacuous else 1
