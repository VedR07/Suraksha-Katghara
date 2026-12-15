"""The two ports (ports.py) and SQLite, the one implementation of each."""

from __future__ import annotations

import ast
import inspect
import json
from pathlib import Path

import pytest
from contract_support import REFUND_CONTRACT_TEXT, REGISTRY, load

import anglers_guardrail
from anglers_guardrail import ports
from anglers_guardrail.asec.engine import AsecOutcome
from anglers_guardrail.asec.verify import verify
from anglers_guardrail.clock import FixedClock
from anglers_guardrail.controller.controller import SqliteExecutionAdapter
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.evidence.resolver import ResolverError, SqliteEvidenceSource
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.ports import EvidenceSource, ExecutionAdapter
from anglers_guardrail.schemas.proposal import parse_proposal
from conftest import NOW

SRC = Path(anglers_guardrail.__file__).parent
DOCS = SRC.parents[1] / "docs"


def _parameters(function) -> list[tuple[str, object]]:
    return [(p.name, p.kind) for p in inspect.signature(function).parameters.values()]


def test_the_sqlite_implementations_satisfy_the_ports(tmp_path: Path) -> None:
    assert isinstance(SqliteEvidenceSource(tmp_path / "x.db"), EvidenceSource)
    assert isinstance(SqliteExecutionAdapter(tmp_path / "x.db", busy_timeout_s=1.0),
                      ExecutionAdapter)


def test_an_implementation_takes_the_arguments_the_port_declares() -> None:
    assert _parameters(SqliteEvidenceSource.resolve) == _parameters(EvidenceSource.resolve)
    assert (_parameters(SqliteExecutionAdapter.commit_allow)
            == _parameters(ExecutionAdapter.commit_allow))


class _Source:
    """An evidence source that fails the way a source can, and records what it was asked."""

    def __init__(self, error: Exception) -> None:
        self.error = error
        self.asked: list[str] = []

    def resolve(self, contract, proposal, *, actor_id, task_id=None):
        self.asked.append(actor_id)
        raise self.error


def _verify_with(source: _Source):
    contract = load(REFUND_CONTRACT_TEXT, "issue_refund")
    proposal = parse_proposal(json.dumps({
        "op": "issue_refund", "target_id": F.ORDER_A,
        "params": {"amount_minor": 100, "currency": "INR"}, "evidence_refs": {}}),
        registry=REGISTRY)
    return verify(contract, proposal, actor_id=F.AGENT, source=source, clock=FixedClock(NOW))


def test_verify_reads_evidence_only_through_the_source_it_is_given() -> None:
    source = _Source(ResolverError("locked", busy=True))
    result = _verify_with(source)
    assert source.asked == [F.AGENT]
    assert result.outcome is AsecOutcome.ERROR
    assert result.reason_code == "DB_BUSY"
    assert result.evidence is None


def test_a_source_that_fails_in_any_other_way_blocks_closed() -> None:
    result = _verify_with(_Source(RuntimeError("boom")))
    assert result.outcome is AsecOutcome.ERROR
    assert result.reason_code == "RESOLVER_ERROR"
    assert result.error == "RuntimeError"


def test_the_pipeline_holds_the_ports(tmp_path: Path) -> None:
    pipeline = Pipeline(tmp_path / "x.db", clock=FixedClock(NOW), busy_timeout_s=0.25)
    assert isinstance(pipeline.evidence_source, SqliteEvidenceSource)
    assert pipeline.evidence_source.db_path == pipeline.db_path
    assert isinstance(pipeline.adapter, SqliteExecutionAdapter)
    assert (pipeline.adapter.db_path, pipeline.adapter.busy_timeout_s) == (pipeline.db_path, 0.25)


@pytest.mark.parametrize(("module", "functions"), [
    ("pipeline.py", {"commit_allow", "resolve", "read_evidence"}),
    ("asec/verify.py", {"resolve", "read_evidence"}),
])
def test_the_core_does_not_call_the_sqlite_functions_around_the_ports(module, functions) -> None:
    tree = ast.parse((SRC / module).read_text("utf-8"))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                for alias in node.names}
    assert not imported & functions


def test_the_atomicity_rule_is_stated_where_an_adapter_author_will_read_it() -> None:
    texts = {"ports.py": inspect.getdoc(ports.ExecutionAdapter.commit_allow),
             "docs/security-model.md": (DOCS / "security-model.md").read_text("utf-8")}
    for where, text in texts.items():
        flat = " ".join(text.split())  # the texts are wrapped; the phrases are not
        for phrase in ("same SQLite transaction", "Tier 2", "outbox", "never presented as atomic"):
            assert phrase in flat, f"{where} must say {phrase!r}"
