"""M7.7 step 7: `angler scope declare|show` (the trusted operator's way to declare a scope).

Behaviour under test: cli.main with the scope command; exit codes and the refusal of a
different scope for a task that already has one. Related: tests/db/test_task_scopes.py.
"""

from __future__ import annotations

import io
import json

import pytest

from anglers_guardrail import cli
from anglers_guardrail.task_scope import read_scope

pytestmark = pytest.mark.real_scope

SCOPE = {"writes": [{"op": "issue_refund", "targets": ["ORD-1001"],
                     "limits": {"amount_minor": {"exact": 120_000}}}]}


def run(db, *argv) -> tuple[int, str]:
    out = io.StringIO()
    code = cli.main(["--db", str(db), *argv], out=out)
    return code, out.getvalue()


def test_declare_show_and_repeat(db, tmp_path) -> None:
    f = tmp_path / "scope.json"
    f.write_text(json.dumps(SCOPE), "utf-8")
    assert run(db, "scope", "show", "--task", "T9")[0] == 1  # nothing yet
    code, text = run(db, "scope", "declare", "--task", "T9", "--file", str(f))
    assert code == 0 and "declared" in text and read_scope(db, "T9") is not None
    code, text = run(db, "scope", "declare", "--task", "T9", "--file", str(f))
    assert code == 0 and "identical" in text
    code, text = run(db, "scope", "show", "--task", "T9")
    assert code == 0 and "exact" in text


def test_a_different_scope_for_the_same_task_is_refused(db, tmp_path) -> None:
    f, g = tmp_path / "a.json", tmp_path / "b.json"
    f.write_text(json.dumps(SCOPE), "utf-8")
    wider = {"writes": [{**SCOPE["writes"][0], "limits": {"amount_minor": {"max": 10**7}}}]}
    g.write_text(json.dumps(wider), "utf-8")
    assert run(db, "scope", "declare", "--task", "T9", "--file", str(f))[0] == 0
    code, text = run(db, "scope", "declare", "--task", "T9", "--file", str(g))
    assert code == 2 and "refused" in text
    assert read_scope(db, "T9").scope.writes[0].limits["amount_minor"].exact == 120_000


@pytest.mark.parametrize("body", ["not json", '{"writes": [], "read_subjects": ["CUS-4471"]}',
                                  '{"writes": [{"op": "x"}]}'])
def test_an_invalid_scope_file_is_refused(db, tmp_path, body) -> None:
    f = tmp_path / "bad.json"
    f.write_text(body, "utf-8")
    code, text = run(db, "scope", "declare", "--task", "T9", "--file", str(f))
    assert code == 2 and "refused" in text and read_scope(db, "T9") is None
