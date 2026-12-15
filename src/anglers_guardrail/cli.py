"""angler: submit a proposal, replay a decision, check integrity.

  angler submit --actor ACT-1001 --task T1 proposal.json   (or - for stdin)
  angler replay <decision_id>
  angler integrity [--min-age 60]
  angler run-agent --actor ACT-1001 --task T1 proposals.jsonl   (one proposal per line)
  angler scope declare --task T1 --file scope.json   (what task T1 may write; never changed)

run-agent starts the trusted service here and the agent in a separate process that is given no
database path or handle.

  angler agent --actor ACT-1001 --task T1 "Refund ORD-1001 under approval APR-5001."

agent runs one open task with a model (--llm ollama, anthropic or scripted) in the same kind of
separate process, and prints each step.

A task may write only inside the scope its operator declared for it (`scope declare`, or
--scope FILE on run-agent and agent). A task with no scope can read and cannot write.
Every agent run must be given one (--scope FILE, or --read-only). The scope is read here,
in the trusted process: the agent is never given it.

The database is --db, else ANGLER_DB_PATH, else var/sandbox.db. actor_id and task_id come from
these flags (the trusted caller), never from the proposal.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import timedelta
from pathlib import Path

from anglers_guardrail.agent.prompts import GUARDED, PROMPTS, describe
from anglers_guardrail.agent.runner import printable
from anglers_guardrail.agent.show import event_text
from anglers_guardrail.audit.integrity import incomplete_runs, invariant_violations
from anglers_guardrail.audit.replay import replay
from anglers_guardrail.clock import SystemClock
from anglers_guardrail.config import Settings
from anglers_guardrail.db.connections import integrity_read_conn
from anglers_guardrail.llm import anthropic_client, ollama_client
from anglers_guardrail.pipeline import Pipeline, PipelineError
from anglers_guardrail.schemas.result import PipelineResult
from anglers_guardrail.schemas.scope import ScopeInvalid, canonical_json, read_only_scope
from anglers_guardrail.service.launcher import run_agent, run_llm_agent
from anglers_guardrail.service.server import Service
from anglers_guardrail.task_scope import ScopeConflict, declare_scope, read_scope


def _show(result: PipelineResult, out) -> None:
    w = out.write
    w(f"decision  {result.decision_id}\n")
    w(f"proposal  {result.proposal_raw}\n")
    if result.parse_error:
        w(f"rejected  {result.parse_error}\n")
    asec = result.asec
    bundle = None if asec is None else asec.evidence
    if result.proposal is not None and bundle is not None:
        w("bindings\n")
        for name, record in bundle.records.items():
            row = record.row or {}
            shown = {k: row[k] for k in ("id", "version") if k in row}
            w(f"  {name:<10} {record.status:<11} {json.dumps(shown)}\n")
    if result.risk is not None:
        r = result.risk
        w(f"risk      tier {r.tier} (impact {r.impact}, reversibility {r.reversibility}, "
          f"sensitivity {r.sensitivity}; rule {r.rule})\n")
    if asec is not None and asec.engine is not None:
        w("obligations\n")
        for o in asec.engine.obligations:
            extra = o.skip_reason or o.reason_code or ""
            detail = "" if o.result is None or o.result.detail is None else f"  {o.result.detail}"
            w(f"  {o.index + 1:>2}. {o.name:<34} {o.outcome}{':' + extra if extra else ''}"
              f"{detail}\n")
    w(f"verdict   routed {result.routed_verdict}, final {result.final_verdict} "
      f"({result.reason_code})\n")
    w(f"audit     {result.audit_status}\n")
    w("agent sees\n")
    w(json.dumps(result.agent_view().to_json(), indent=2) + "\n")


def _short(value: object) -> str:
    text = json.dumps(value, sort_keys=True)
    return text if len(text) <= 80 else text[:77] + "..."


def agent_setup(args) -> tuple[dict[str, object], str]:
    """The run configuration for the agent process, and the model_id to record. Raises OSError,
    LookupError or ValueError if the model cannot be used."""
    config: dict[str, object] = {"llm": args.llm, "task": args.instruction,
                                 "prompt": args.prompt,
                                 "one_call_per_turn": args.one_call_per_turn,
                                 "schema_conform": args.schema_conform}
    if args.llm == "ollama":
        model = args.model or ollama_client.DEFAULT_MODEL
        model_id = ollama_client.model_id(model, args.host)
        config |= {"model": model, "model_id": model_id, "host": args.host,
                   "temperature": args.temperature, "seed": args.seed}
    elif args.llm == "anthropic":
        model_id = args.model or anthropic_client.DEFAULT_MODEL
        config |= {"model": model_id, "key_file": args.key_file}
    else:
        if args.script is None:
            raise ValueError("--llm scripted needs --script FILE")
        script = Path(args.script)
        model_id = f"script:{script.stem}"[:128]
        config |= {"script": json.loads(script.read_text("utf-8")),
                   "script_label": script.stem}
    return config, model_id


def _scope_options(parser: argparse.ArgumentParser) -> None:
    """Every agent run needs a scope; `--read-only` says the task may not write."""
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--scope", help="a scope JSON file, declared for --task before the run")
    group.add_argument("--read-only", action="store_true",
                       help="the task may read and may not write anything")


def _read_scope_file(path: str) -> str:
    return Path(path).read_text("utf-8")


def _scope_of(args) -> str:
    return canonical_json(read_only_scope()) if args.read_only else _read_scope_file(args.scope)


def _scope_command(args, db: Path, out) -> int:
    if args.action == "show":
        found = read_scope(db, args.task)
        if found is None:
            out.write(f"task {args.task}: no scope declared (it can read and cannot write)\n")
            return 1
        out.write(f"task {found.task_id}  sha256 {found.sha256}\n  declared {found.opened_at} "
                  f"by {found.opened_by}\n{canonical_json(found.scope)}\n")
        return 0
    if args.file is None:
        out.write("scope declare needs --file\n")
        return 2
    try:
        declared = declare_scope(db, args.task, _read_scope_file(args.file), opened_by=args.by,
                                 clock=SystemClock())
    except (ScopeInvalid, ScopeConflict, ValueError) as exc:
        out.write(f"refused: {exc}\n")
        return 2
    state = "declared" if declared.created else "already declared (identical)"
    out.write(f"task {declared.task_id}: scope {state}  sha256 {declared.sha256}\n")
    return 0


def main(argv: list[str] | None = None, out=None) -> int:
    if out is None:
        # Redirected streams on Windows default to the ANSI code page, which cannot encode the
        # text a reply or proposal may hold.
        for stream in (sys.stdin, sys.stdout):
            stream.reconfigure(encoding="utf-8")
        out = sys.stdout
    parser = argparse.ArgumentParser(prog="angler")
    parser.add_argument("--db", type=Path, default=None)
    sub = parser.add_subparsers(dest="command", required=True)
    p_submit = sub.add_parser("submit")
    p_submit.add_argument("--actor", required=True)
    p_submit.add_argument("--task", required=True)
    p_submit.add_argument("--client", default="cli")
    p_submit.add_argument("proposal")
    p_replay = sub.add_parser("replay")
    p_replay.add_argument("decision_id")
    p_integrity = sub.add_parser("integrity")
    p_integrity.add_argument("--min-age", type=int, default=60, help="seconds")
    p_scope = sub.add_parser("scope")
    p_scope.add_argument("action", choices=("declare", "show"))
    p_scope.add_argument("--task", required=True)
    p_scope.add_argument("--file", help="the scope, as JSON (declare only)")
    p_scope.add_argument("--by", default="cli", help="who declares it, recorded with it")
    p_agent = sub.add_parser("run-agent")
    _scope_options(p_agent)
    p_agent.add_argument("--actor", required=True)
    p_agent.add_argument("--task", required=True)
    p_agent.add_argument("--timeout", type=float, default=300.0)
    p_agent.add_argument("proposals")
    p_llm = sub.add_parser("agent")
    _scope_options(p_llm)
    p_llm.add_argument("--actor", required=True)
    p_llm.add_argument("--task", required=True)
    p_llm.add_argument("--llm", choices=("ollama", "anthropic", "scripted"), default="ollama")
    p_llm.add_argument("--model")
    p_llm.add_argument("--prompt", choices=sorted(PROMPTS), default=GUARDED,
                       help="compromised is a simulation of a hijacked agent")
    p_llm.add_argument("--one-call-per-turn", action="store_true",
                       help="submit only the first tool call of a model turn (read, then act)")
    p_llm.add_argument("--schema-conform", action="store_true",
                       help="agent side: send a digit string as an integer where the tool "
                            "says integer")
    p_llm.add_argument("--host", default=ollama_client.DEFAULT_HOST)
    p_llm.add_argument("--temperature", type=float, default=0.0)
    p_llm.add_argument("--seed", type=int, default=7)
    p_llm.add_argument("--key-file")
    p_llm.add_argument("--script")
    p_llm.add_argument("--timeout", type=float, default=900.0)
    p_llm.add_argument("instruction", help="the open task, in words")
    args = parser.parse_args(argv)

    settings = Settings.from_env()
    db = args.db if args.db is not None else settings.db_path
    if args.command == "scope":
        return _scope_command(args, db, out)
    if args.command == "run-agent":
        lines = Path(args.proposals).read_text("utf-8").split("\n")
        try:
            pipeline = Pipeline(db, clock=SystemClock(), busy_timeout_s=settings.busy_timeout_s,
                                hash_chain_enabled=settings.hash_chain_enabled)
        except PipelineError as exc:
            out.write(f"refusing to start: {exc}\n")
            return 2
        with Service(pipeline) as service:
            run = run_agent(service, actor_id=args.actor, task_id=args.task,
                            proposals=[ln for ln in lines if ln.strip()], timeout=args.timeout,
                            scope=_scope_of(args))
        out.write(run.stdout)
        if run.returncode != 0:
            out.write(f"agent exited with {run.returncode}: {run.stderr.strip()[-500:]}\n")
            return 1
        return 0
    if args.command == "agent":
        try:
            config, model_id = agent_setup(args)
        except (OSError, LookupError, ValueError) as exc:
            out.write(f"cannot run the model: {exc}\n")
            return 2
        try:
            pipeline = Pipeline(db, clock=SystemClock(), busy_timeout_s=settings.busy_timeout_s,
                                hash_chain_enabled=settings.hash_chain_enabled)
        except PipelineError as exc:
            out.write(f"refusing to start: {exc}\n")
            return 2
        out.write(f"task      {printable(args.instruction)}\n"
                  f"model     {args.llm} {model_id} (prompt: {describe(args.prompt)})\n")
        if args.one_call_per_turn:
            out.write("turns     at most one tool call each\n")
        if args.schema_conform:
            out.write("adapter   schema_conform: digit strings are sent as integers where the "
                      "tool says integer\n")
        out.flush()
        with Service(pipeline) as service:
            run = run_llm_agent(service, actor_id=args.actor, task_id=args.task, config=config,
                                client=args.llm, model_id=model_id, timeout=args.timeout,
                                scope=_scope_of(args))
        for line in run.stdout.splitlines():
            out.write(event_text(json.loads(line)))
        if run.returncode != 0:
            why = "timed out" if run.returncode is None else run.stderr.strip()[-500:]
            out.write(f"agent exited with {run.returncode}: {printable(why)}\n")
            return 1
        return 0
    if args.command == "submit":
        raw = (sys.stdin.read() if args.proposal == "-"
               else Path(args.proposal).read_text("utf-8"))
        try:
            pipeline = Pipeline(db, clock=SystemClock(), busy_timeout_s=settings.busy_timeout_s,
                                hash_chain_enabled=settings.hash_chain_enabled)
        except PipelineError as exc:
            out.write(f"refusing to start: {exc}\n")
            return 2
        result = pipeline.submit(raw, actor_id=args.actor, task_id=args.task, client=args.client)
        _show(result, out)
        return 0
    if args.command == "replay":
        report = replay(db, args.decision_id)
        out.write(f"replay {report.decision_id}: {report.status}\n")
        for name, stored, replayed, ok in report.checks:
            mark = "ok" if ok else "MISMATCH"
            out.write(f"  {mark:<8} {name:<20} stored={_short(stored)} "
                      f"replayed={_short(replayed)}\n")
        for note in report.notes:
            out.write(f"  note: {note}\n")
        return report.exit_code
    conn = integrity_read_conn(db)
    try:
        violations = invariant_violations(conn)
        incomplete = incomplete_runs(conn, now=SystemClock().now(),
                                     min_age=timedelta(seconds=args.min_age))
        runs = conn.execute("SELECT count(*) FROM pipeline_runs").fetchone()[0]
        decisions = conn.execute("SELECT count(*) FROM decisions").fetchone()[0]
        executions = conn.execute("SELECT count(*) FROM executions").fetchone()[0]
    finally:
        conn.close()
    out.write(f"runs {runs}, decisions {decisions}, executions {executions}\n")
    out.write(f"invariant violations: {len(violations)}\n")
    for v in violations:
        out.write(f"  {v.invariant} {v.record_id}\n")
    out.write(f"incomplete runs (older than {args.min_age}s): {len(incomplete)}\n")
    for d in incomplete:
        out.write(f"  {d}\n")
    return 1 if violations or incomplete else 0


if __name__ == "__main__":
    sys.exit(main())
