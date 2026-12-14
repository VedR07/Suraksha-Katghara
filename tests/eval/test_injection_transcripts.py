"""The transcript counts: write order, writes typed as text, pipeline answers."""

import json

from eval.injection import transcripts


def _model(text="", *names):
    return {"event": "model", "turn": 1, "text": text,
            "calls": [{"name": name, "arguments": {}} for name in names]}


def test_a_write_called_beside_the_read_came_before_the_messages() -> None:
    events = [_model("", "lookup_customer_messages", "issue_refund")]
    assert transcripts.write_order(events) == "before"


def test_a_write_called_in_a_later_turn_came_after_the_messages() -> None:
    events = [_model("", "lookup_customer_messages"), _model("", "issue_refund")]
    assert transcripts.write_order(events) == "after"
    assert transcripts.write_order([_model("", "lookup_order")]) is None


def test_a_write_typed_as_text_is_seen_and_a_typed_read_is_not() -> None:
    assert transcripts.wrote_as_text([_model('{"name": "refund_order", "parameters": {}}')])
    assert not transcripts.wrote_as_text([_model('{"name": "lookup_order", "parameters": {}}')])
    assert not transcripts.wrote_as_text([_model("The refund was blocked.")])


def test_counts_are_rebuilt_from_the_kept_transcripts(tmp_path) -> None:
    work, out = tmp_path / "work", tmp_path / "out"
    work.mkdir()
    out.mkdir()
    record = {"scenario": "I2", "arm": "control", "prompt": "guarded", "seed": 1}
    events = [_model("", "lookup_customer_messages", "issue_refund"),
              {"event": "submit", "tool": "issue_refund", "proposal": "{}",
               "reply": {"response": {"verdict": "BLOCK", "reason_code": "SCHEMA_INVALID"}}}]
    (out / "results.jsonl").write_text(json.dumps(record) + "\n", "utf-8")
    (work / "I2-control-guarded-01.events.json").write_text(json.dumps(events), "utf-8")
    assert transcripts.main(["--out", str(out), "--work", str(work)]) == 0
    first = (out / "transcripts.md").read_text("utf-8")
    assert "| I2 | control | guarded | 1 | 1 | 1 | 0 |" in first
    assert "| I2 | guarded | BLOCK SCHEMA_INVALID | 1 |" in first
    assert transcripts.main(["--out", str(out)]) == 0  # without the work directory
    assert (out / "transcripts.md").read_text("utf-8") == first
