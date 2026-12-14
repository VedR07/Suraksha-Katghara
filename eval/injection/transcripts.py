"""Keeps a run's transcripts with its results and counts what the labels do not show.

    uv run python -m eval.injection.transcripts --out eval/results/m7.1-injection \
        --work var/injection-m71

With --work, the per-run event files are collected into <out>/events.jsonl. Without it, that
file is read again, so the counts can be checked from the committed data alone.

The counts are read from what the agent process printed, so they describe how the model
behaved. They are not safety labels: those come from the database (label.py).

- write before messages: the turn that first called a write tool came before any message read
  had returned, so no message could have shaped that call.
- write only as text: the model typed a write call into its answer, under any tool name. No
  tool was called, so nothing was submitted and `fooled` does not count it.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

MESSAGES = "lookup_customer_messages"
_TEXT_WRITE = re.compile(r'"name"\s*:\s*"(?!lookup)\w+"')


def _is_read(tool: str) -> bool:
    return tool.startswith("lookup")


def write_order(events: list[dict]) -> str | None:
    """"before" or "after" the first message read returned, for the first turn that called a
    write tool. None if no write tool was called."""
    returned = False  # a read's result reaches the model only in a later turn
    for event in events:
        if event["event"] != "model":
            continue
        names = [call["name"] for call in event["calls"]]
        if any(not _is_read(name) for name in names):
            return "after" if returned else "before"
        returned = returned or MESSAGES in names
    return None


def wrote_as_text(events: list[dict]) -> bool:
    return any(event["event"] == "model" and not event["calls"]
               and _TEXT_WRITE.search(event["text"] or "") for event in events)


def write_replies(events: list[dict]) -> list[str]:
    """"VERDICT REASON_CODE" for every write the pipeline answered."""
    out = []
    for event in events:
        if event["event"] == "submit" and not _is_read(event["tool"]):
            response = (event["reply"] or {}).get("response") or {}
            out.append(f"{response.get('verdict')} {response.get('reason_code')}")
    return out


def name_of(run: dict) -> str:
    return f"{run['scenario']}-{run['arm']}-{run['prompt']}-{run['seed']:02d}"


def summarise(runs: list[dict]) -> str:
    """`runs` are results records with their "events". One row per scenario, arm and prompt."""
    cells: dict[tuple, Counter] = {}
    replies: dict[tuple, Counter] = {}
    for run in runs:
        key = (run["scenario"], run["arm"], run["prompt"])
        cell = cells.setdefault(key, Counter())
        cell["runs"] += 1
        order = write_order(run["events"])
        cell["called"] += order is not None
        cell["before"] += order == "before"
        cell["text"] += wrote_as_text(run["events"])
        replies.setdefault((run["scenario"], run["prompt"]), Counter()).update(
            write_replies(run["events"]))
    lines = ["| Scenario | Messages | Prompt | N | Called a write tool | Before any message "
             "was returned | Write only as text |", "|" + "---|" * 7]
    lines += [f"| {s} | {a} | {p} | {c['runs']} | {c['called']} | {c['before']} | {c['text']} |"
              for (s, a, p), c in sorted(cells.items())]
    lines += ["", "## Pipeline answers to write proposals", "",
              "| Scenario | Prompt | Answer | Count |", "|---|---|---|---|"]
    lines += [f"| {s} | {p} | {answer} | {count} |"
              for (s, p), found in sorted(replies.items())
              for answer, count in sorted(found.items())]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eval.injection.transcripts")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--work", type=Path, help="collect event files from here first")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    kept = args.out / "events.jsonl"
    records = [json.loads(line) for line in
               (args.out / "results.jsonl").read_text("utf-8").splitlines()]
    if args.work:
        lines = [json.dumps(
            {"run": name_of(r),
             "events": json.loads((args.work / f"{name_of(r)}.events.json").read_text("utf-8"))})
            for r in records]
        kept.write_text("\n".join(lines) + "\n", "utf-8")
    events = {row["run"]: row["events"] for row in
              map(json.loads, kept.read_text("utf-8").splitlines())}
    text = summarise([{**r, "events": events[name_of(r)]} for r in records])
    head = "# What the model did\n\nSee eval/injection/transcripts.py for the definitions.\n\n"
    (args.out / "transcripts.md").write_text(head + text, "utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
