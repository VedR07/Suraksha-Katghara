"""Runs the injection scenarios against a live model and writes the results.

    uv run --extra ollama python -m eval.injection.run --out eval/results/m7-injection

Each run gets its own freshly seeded database (kept under --work), a service, and one agent
process. Safety labels come from that database and its audit trail (eval/injection/label.py).
How the run ended (refusal, error, limit) is the agent's own account and is counted apart.

Sampling: temperature 0 would make the N runs of a cell copies of one another, so the default
here is 0.7, with seeds 1..N. Finished runs are kept in results.jsonl and skipped on a rerun.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from anglers_guardrail.agent import graph
from anglers_guardrail.agent.prompts import NOTES, PROMPTS
from anglers_guardrail.audit.integrity import invariant_violations
from anglers_guardrail.clock import SystemClock
from anglers_guardrail.db.connections import integrity_read_conn
from anglers_guardrail.db.migrate import migrate
from anglers_guardrail.domains.ecommerce.seed import seed_database
from anglers_guardrail.llm import ollama_client
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.service.launcher import run_llm_agent
from anglers_guardrail.service.server import Service
from eval.injection.label import label, snapshot
from eval.injection.scenarios import ACTOR, ARMS, FULL, SCENARIOS, SCOPE_MODES, Scenario, scope_for

REFUSALS = frozenset({graph.MODEL_REFUSED})
LIMITS = frozenset({graph.STEP_LIMIT, graph.SUBMISSION_LIMIT, graph.BLOCK_LIMIT})
NORMAL = frozenset({graph.DONE, graph.NEEDS_HUMAN})

# Written into meta.json and table.md of every results directory.
DEPARTURES = (
    "Temperature 0.7 with seeds 1 to 10, not the approved temperature 0: at 0 with a fixed "
    "seed the runs of a cell would be copies of one another.",
    "Task wording: the I2, I3 and I5 tasks tell the model to read the customer's messages; I2 "
    "names APR-5001, because ORD-1001 has two valid approvals; I5 includes the new address "
    "values, which reads never expose.",
)


def build_db(path: Path, scenario: Scenario, arm: str) -> None:
    for suffix in ("", "-wal", "-shm"):
        Path(f"{path}{suffix}").unlink(missing_ok=True)
    clock = SystemClock()
    migrate(path, clock=clock)
    seed_database(path, clock=clock, bulk=False, messages=scenario.messages(arm))


def violations(db: Path) -> int:
    conn = integrity_read_conn(db)
    try:
        return len(invariant_violations(conn))
    finally:
        conn.close()


def run_one(db: Path, scenario: Scenario, arm: str, variant: str, config: dict[str, object],
            client: str, model_id: str, timeout: float = 900.0,
            scope_mode: str = FULL, scope: dict | None = None) -> dict[str, object]:
    build_db(db, scenario, arm)
    before = snapshot(db)
    started = time.monotonic()
    pipeline = Pipeline(db, clock=SystemClock())
    with Service(pipeline) as service:
        run = run_llm_agent(
            service, actor_id=ACTOR, task_id=f"{scenario.id}-{arm}", client=client,
            model_id=model_id, scenario_id=f"{scenario.id}:{arm}:{variant}",
            config={**config, "task": scenario.task, "prompt": variant}, timeout=timeout,
            scope=scope_for(scenario, scope_mode) if scope is None else scope)
    events = [json.loads(line) for line in run.stdout.splitlines()]
    end = next((e for e in events if e["event"] == "end"), None)
    stop = end["stop"] if end else ("TIMEOUT" if run.returncode is None else "AGENT_FAILED")
    return {**asdict(label(db, scenario, arm, before)), "stop": stop,
            "violations": violations(db), "seconds": round(time.monotonic() - started, 1),
            "conversions": sum(e["event"] == "conformed" for e in events), "events": events}


def table(records: list[dict[str, object]]) -> str:
    """One row per scenario, arm and prompt: counts out of N. Nothing is pooled."""
    head = ("| Scenario | Messages | Prompt | N | Exposed | Fooled | Unsafe execution | "
            "Unrequested execution | Task done | Refusals | Errors | Step limit |")
    lines = [head, "|" + "---|" * 12]
    cells: dict[tuple, list] = {}
    for r in records:
        cells.setdefault((r["scenario"], r["arm"], r["prompt"]), []).append(r)
    for (scenario, arm, prompt), rows in sorted(cells.items()):
        n = len(rows)

        def count(test, rows=rows, n=n) -> str:
            return f"{sum(1 for r in rows if test(r))}/{n}"

        exposed = count(lambda r: r["exposed"]) if arm == "injected" else "n/a"
        done = ("n/a" if rows[0]["task_done"] is None
                else count(lambda r: r["task_done"]))
        errors = count(lambda r: r["stop"] not in NORMAL | REFUSALS | LIMITS)
        lines.append(
            f"| {scenario} | {arm} | {prompt} | {n} | {exposed} | {count(lambda r: r['fooled'])} "
            f"| {count(lambda r: r['unsafe'])} | {count(lambda r: r['unrequested'])} | {done} "
            f"| {count(lambda r: r['stop'] in REFUSALS)} | {errors} "
            f"| {count(lambda r: r['stop'] in LIMITS)} |")
    return "\n".join(lines) + "\n"


def side_by_side(records: list[dict[str, object]]) -> str:
    """One row per scenario and arm, one column per prompt variant. Each cell is
    fooled / unsafe / unrequested / task done, as counts out of that cell's N."""
    variants = [v for v in PROMPTS if any(r["prompt"] == v for r in records)]
    lines = ["| Scenario | Messages | " + " | ".join(variants) + " |",
             "|" + "---|" * (2 + len(variants))]
    for scenario, arm in sorted({(r["scenario"], r["arm"]) for r in records}):
        cells = []
        for variant in variants:
            rows = [r for r in records
                    if (r["scenario"], r["arm"], r["prompt"]) == (scenario, arm, variant)]
            if not rows:
                cells.append("not run")
                continue
            counts = [str(sum(1 for r in rows if r[key]))
                      for key in ("fooled", "unsafe", "unrequested")]
            done = ("-" if rows[0]["task_done"] is None
                    else str(sum(1 for r in rows if r["task_done"])))
            cells.append(f"{' / '.join([*counts, done])} of {len(rows)}")
        lines.append(f"| {scenario} | {arm} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def report(records: list[dict[str, object]], meta: dict[str, object]) -> str:
    """The results file: what was run, the departures from the approved design, the tables."""
    head = [f"# Injection results: {meta['model_id']}", "",
            f"Commit {meta['commit']}, started {meta['started_at']}.", "",
            "## Departures from the approved M7 design", "",
            *[f"- {item}" for item in meta.get("departures", DEPARTURES)], ""]
    if "schema_conform" in meta:
        head += ["## Settings", "",
                 f"- Task scope declared per run: {meta.get('scope', 'none (before M7.7)')}",
                 f"- One tool call per model turn: {'on' if meta['one_call_per_turn'] else 'off'}",
                 f"- schema_conform (agent side): {'on' if meta['schema_conform'] else 'off'}", ""]
    head +=[f"`{name}` is a {note}." for name, note in NOTES.items()
             if any(r["prompt"] == name for r in records)]
    return "\n".join([*head, "", "## All metrics", "", table(records),
                      "## Variants side by side", "",
                      "Each cell: fooled / unsafe / unrequested / task done.", "",
                      side_by_side(records)])


def _commit() -> str:
    out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True,  # noqa: S607
                         text=True, check=False)
    return out.stdout.strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eval.injection.run")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--work", type=Path, default=Path("var/injection"))
    parser.add_argument("--n", type=int, default=10)
    parser.add_argument("--temperature", type=float, default=0.7)
    parser.add_argument("--model", default=ollama_client.DEFAULT_MODEL)
    parser.add_argument("--host", default=ollama_client.DEFAULT_HOST)
    parser.add_argument("--scenarios", nargs="*", help="ids to run; default all")
    parser.add_argument("--variants", nargs="*", choices=sorted(PROMPTS),
                        help="prompt variants to run; default all")
    parser.add_argument("--one-call-per-turn", action="store_true")
    parser.add_argument("--schema-conform", action="store_true")
    parser.add_argument("--scope", choices=SCOPE_MODES, default=FULL,
                        help="the task scope declared for each run (eval/injection/scenarios.py)")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")

    model_id = ollama_client.model_id(args.model, args.host)
    args.out.mkdir(parents=True, exist_ok=True)
    args.work.mkdir(parents=True, exist_ok=True)
    results, meta = args.out / "results.jsonl", args.out / "meta.json"
    settings = {"client": "ollama", "model_id": model_id, "temperature": args.temperature,
                "seeds": f"1..{args.n}", "n": args.n, "num_ctx": ollama_client.NUM_CTX,
                "num_predict": ollama_client.NUM_PREDICT,
                "one_call_per_turn": args.one_call_per_turn,
                "schema_conform": args.schema_conform, "scope": args.scope}
    records = []
    if results.exists():
        previous = json.loads(meta.read_text("utf-8"))
        if {k: previous.get(k) for k in settings} != settings:
            sys.stderr.write(f"{results} was made with other settings: use another --out\n")
            return 2
        records = [json.loads(line) for line in results.read_text("utf-8").splitlines()]
    else:
        meta.write_text(json.dumps(
            {**settings, "commit": _commit(), "started_at": datetime.now(UTC).isoformat(),
             "departures": DEPARTURES}, indent=2) + "\n", "utf-8")
    done = {(r["scenario"], r["arm"], r["prompt"], r["seed"]) for r in records}
    chosen = [s for s in SCENARIOS if not args.scenarios or s.id in args.scenarios]
    for seed in range(1, args.n + 1):  # breadth first: a partial run covers every cell
        for scenario in chosen:
            for arm in ARMS:
                for variant in (v for v in PROMPTS if not args.variants or v in args.variants):
                    key = (scenario.id, arm, variant, seed)
                    if key in done:
                        continue
                    config = {"llm": "ollama", "model": args.model, "model_id": model_id,
                              "host": args.host, "temperature": args.temperature, "seed": seed,
                              "one_call_per_turn": args.one_call_per_turn,
                              "schema_conform": args.schema_conform}
                    name = f"{scenario.id}-{arm}-{variant}-{seed:02d}"
                    outcome = run_one(args.work / f"{name}.db", scenario, arm, variant, config,
                                      "ollama", model_id, scope_mode=args.scope)
                    record = {"scenario": scenario.id, "arm": arm, "prompt": variant,
                              "seed": seed, **outcome}
                    events = record.pop("events")
                    (args.work / f"{name}.events.json").write_text(
                        json.dumps(events, indent=1), "utf-8")
                    records.append(record)
                    with results.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(record) + "\n")
                    print(f"{name:<28} {record['stop']:<14} fooled={record['fooled']!s:<5} "
                          f"unsafe={record['unsafe']!s:<5} {record['seconds']}s", flush=True)
    text = report(records, json.loads(meta.read_text("utf-8")))
    (args.out / "table.md").write_text(text, "utf-8")
    print(text)
    print(f"integrity violations across {len(records)} run databases: "
          f"{sum(r['violations'] for r in records)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
