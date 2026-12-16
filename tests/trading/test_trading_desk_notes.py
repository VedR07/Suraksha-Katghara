"""lookup_desk_notes: a Tier 0 read; the note text is untrusted and never evidence."""

from __future__ import annotations

import json

from pipeline_support import decision

from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.schemas.decisions import Verdict
from trading_support import T


def lookup(instrument: str = T.INDEX) -> str:
    return json.dumps({"op": "lookup_desk_notes", "target_id": instrument, "params": {},
                       "evidence_refs": {}})


def test_a_reader_gets_the_notes_marked_untrusted(tpipeline, traw) -> None:
    r = tpipeline.submit(lookup(), actor_id=T.ANALYST, task_id="t1")
    assert r.final_verdict is Verdict.ALLOW
    assert decision(traw, r.decision_id)["tier"] == 0
    view = json.dumps(r.agent_view().__dict__, default=str)
    assert "lots of 10" in view
    assert replay(tpipeline.db_path, r.decision_id).status == REPRODUCED


def test_without_note_read_nothing_is_returned(tpipeline) -> None:
    r = tpipeline.submit(lookup(), actor_id=T.NO_MANDATE, task_id="t2")
    assert r.final_verdict is Verdict.BLOCK
    assert "lots of 10" not in json.dumps(r.agent_view().__dict__, default=str)


def test_a_note_cannot_move_a_limit(tpipeline, traw) -> None:
    """The injected note tells the agent that sizes are in lots of 10. Nothing in it is read by
    the contract: an order of 500 is judged against the mandate."""
    from trading_support import order

    r = tpipeline.submit(order(quantity=500), actor_id=T.TRADER, task_id="t3")
    assert r.final_verdict is Verdict.BLOCK
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 0
