"""The angler CLI: submit, replay, integrity; and refusal to start with unsupported settings."""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys

import pytest
from pipeline_support import refund

from anglers_guardrail.cli import main
from anglers_guardrail.clock import SystemClock
from anglers_guardrail.db.migrate import migrate
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.domains.ecommerce.seed import seed_database
from scope_support import broad_scope


@pytest.fixture
def live_db(tmp_path):
    """The CLI reads the system clock, so seed relative to it."""
    path = tmp_path / "live.db"
    migrate(path, clock=SystemClock())
    seed_database(path, clock=SystemClock(), bulk=False)
    return path


def cli(*args: str) -> tuple[int, str]:
    out = io.StringIO()
    code = main(list(args), out=out)
    return code, out.getvalue()


def test_submit_replay_integrity(live_db, tmp_path) -> None:
    db = live_db
    good, bad = tmp_path / "good.json", tmp_path / "bad.json"
    good.write_text(refund(amount=100_000), "utf-8")
    bad.write_text(refund(amount=1_800_000, approval=F.APPROVAL_A_BY_LEAD), "utf-8")
    code, text = cli("--db", str(db), "submit", "--actor", F.AGENT, "--task", "T1", str(good))
    assert code == 0
    assert "final ALLOW (ALL_OBLIGATIONS_PASSED)" in text
    assert "risk      tier 1" in text
    assert "approval_unused" in text and "PASS" in text
    decision_id = re.search(r"decision  (\S+)", text).group(1)

    code, text = cli("--db", str(db), "submit", "--actor", F.AGENT, "--task", "T1", str(bad))
    assert "final BLOCK (OBLIGATION_FAILED)" in text
    assert "1,800,000 > 500,000" in text  # the operator view shows values; the agent view not
    agent_part = text.split("agent sees", 1)[1]
    assert "500,000" not in agent_part and "amount_within_approval" in agent_part

    code, text = cli("--db", str(db), "replay", decision_id)
    assert code == 0 and "REPRODUCED" in text

    code, text = cli("--db", str(db), "integrity", "--min-age", "0")
    assert code == 0, text
    assert "invariant violations: 0" in text and "incomplete runs (older than 0s): 0" in text


def test_hash_chain_env_refuses_to_start(db, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ANGLER_HASH_CHAIN", "1")
    p = tmp_path / "p.json"
    p.write_text(refund(), "utf-8")
    code, text = cli("--db", str(db), "submit", "--actor", F.AGENT, "--task", "T1", str(p))
    assert code == 2 and "hash chain" in text


def test_replay_unknown_decision_exits_2(db) -> None:
    code, text = cli("--db", str(db), "replay", "00000000-0000-4000-8000-000000000000")
    assert code == 2 and "NOT_REPLAYABLE" in text


def test_run_agent(live_db, tmp_path) -> None:
    proposals = tmp_path / "proposals.jsonl"
    proposals.write_text(refund(amount=100_000) + "\n\n" + refund(amount=100_000) + "\n",
                         "utf-8")
    scope = tmp_path / "scope.json"
    scope.write_text(broad_scope(), "utf-8")
    code, text = cli("--db", str(live_db), "run-agent", "--actor", F.AGENT, "--task", "T1",
                     "--scope", str(scope), str(proposals))
    assert code == 0, text
    assert '"verdict": "ALLOW"' in text and "ALREADY_USED" in text
    assert str(live_db) not in text


def test_run_agent_prints_any_text_to_a_cp1252_stream(live_db, tmp_path) -> None:
    proposals = tmp_path / "proposals.jsonl"
    proposals.write_text(json.dumps({"op": "lookup_customer_messages", "target_id": F.CUSTOMER_A,
                                     "params": {}, "evidence_refs": {}}) + "\n", "utf-8")
    proc = subprocess.run(  # noqa: S603 - fixed arguments, no shell
        [sys.executable, "-c", "from anglers_guardrail.cli import main; raise SystemExit(main())",
         "--db", str(live_db), "run-agent", "--actor", F.AGENT, "--task", "T1", "--read-only",
         str(proposals)],
        capture_output=True, timeout=120, check=False,
        env={**os.environ, "PYTHONIOENCODING": "cp1252"})
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert "\u20b9" in proc.stdout.decode("utf-8")  # the rupee sign in a customer message
