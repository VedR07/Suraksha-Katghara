"""The version of the core's mandatory rules is recorded on every decision."""

from __future__ import annotations

import pytest
from pipeline_support import refund

from anglers_guardrail.audit.reader import read_audit_row
from anglers_guardrail.core_rules import CURRENT_CORE_RULES_VERSION, check_version
from anglers_guardrail.domains.ecommerce.seed import Fixture as F


@pytest.mark.parametrize("proposal", [refund(), refund(approval=None), "{not json"])
def test_every_decision_records_the_current_rules_version(pipeline, db, proposal) -> None:
    result = pipeline.submit(proposal, actor_id=F.AGENT, task_id="t")
    row = read_audit_row(db, result.decision_id)
    assert row["decision"]["core_rules_version"] == CURRENT_CORE_RULES_VERSION


@pytest.mark.parametrize("version", range(1, CURRENT_CORE_RULES_VERSION + 1))
def test_a_known_version_is_accepted(version) -> None:
    assert check_version(version) == version


@pytest.mark.parametrize("version", [0, -1, CURRENT_CORE_RULES_VERSION + 1, True, "1", None, 1.0])
def test_an_unknown_version_is_refused(version) -> None:
    with pytest.raises(ValueError):
        check_version(version)
