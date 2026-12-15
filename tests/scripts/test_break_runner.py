"""The break-check runner refuses to run breaks that no longer match the source, before it runs or
changes anything, and every committed break script's targets match the current source."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

BREAKS_DIR = Path(__file__).resolve().parents[2] / "scripts" / "break_checks"
sys.path.insert(0, str(BREAKS_DIR))

import _runner  # noqa: E402
from _runner import Break, anchor_problems, run_breaks  # noqa: E402

SCRIPTS = sorted(p for p in BREAKS_DIR.glob("m*.py"))


def write(tmp_path: Path, text: str) -> Path:
    (tmp_path / "f.py").write_text(text, encoding="utf-8")
    return tmp_path


def test_a_target_that_occurs_once_is_accepted(tmp_path) -> None:
    root = write(tmp_path, "a = 1\nb = 2\n")
    assert anchor_problems([Break("(1)", "f.py", "a = 1", "a = 2")], root) == []


@pytest.mark.parametrize(("text", "count"), [("b = 2\n", 0), ("a = 1\na = 1\n", 2)])
def test_a_target_that_occurs_other_than_once_is_reported(tmp_path, text, count) -> None:
    root = write(tmp_path, text)
    (problem,) = anchor_problems([Break("(7) x", "f.py", "a = 1", "a = 2")], root)
    assert "(7) x" in problem and f"{count} times" in problem and "f.py" in problem


def test_a_missing_file_is_reported(tmp_path) -> None:
    (problem,) = anchor_problems([Break("(2)", "nope.py", "a", "b")], tmp_path)
    assert "does not exist" in problem


def test_every_problem_is_listed_not_just_the_first(tmp_path) -> None:
    root = write(tmp_path, "a = 1\n")
    breaks = [Break("(1)", "f.py", "x", "y"), Break("(2)", "f.py", "a = 1", "z"),
              Break("(3)", "f.py", "q", "r")]
    assert [p.split(":")[0] for p in anchor_problems(breaks, root)] == ["(1)", "(3)"]


def test_run_breaks_exits_non_zero_and_runs_nothing_when_a_target_is_stale(
        monkeypatch, capsys) -> None:
    def forbidden(*_args, **_kwargs):
        raise AssertionError("ran something before checking the targets")

    monkeypatch.setattr(_runner, "_pytest", forbidden)
    monkeypatch.setattr(_runner, "_write", forbidden)
    monkeypatch.setattr(_runner, "_uncommitted", forbidden)
    good = Break("(1) good", "pyproject.toml", "[project]", "[projekt]")
    stale = Break("(2) stale", "pyproject.toml", "text that is not in the file", "x")
    assert run_breaks([good, stale]) == 2
    out = capsys.readouterr().out
    assert "refusing to run" in out and "(2) stale" in out and "(1) good" not in out


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.stem)
def test_every_break_script_matches_the_current_source(script) -> None:
    spec = importlib.util.spec_from_file_location(f"breaks_{script.stem}", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if hasattr(module, "BREAKS"):
        breaks = module.BREAKS
    else:
        breaks = module.NAMED + module.obligation_breaks()
    assert breaks, script.name
    assert anchor_problems(breaks) == []
