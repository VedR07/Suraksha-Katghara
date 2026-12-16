"""angler-demo: host the trusted service and start the Streamlit screen.

  uv run --extra demo angler-demo            seeds var/demo if missing, then serves 127.0.0.1
  uv run --extra demo angler-demo --reset    rebuilds both databases and exits
  uv run --extra demo angler-demo --check    preflight: prints PASS/FAIL per item, changes nothing

The service (pipeline, controller, every write connection to the ASEC database) runs in this
process. The Streamlit process is its client: it gets the session keys and the database paths
it reads from, in ANGLER_DEMO.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import subprocess
import sys
import time
import webbrowser
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

from anglers_guardrail.clock import SystemClock
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.llm import ollama_client
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.service.server import Service
from demo.reset import ASEC_DB, UNPROTECTED_DB, reset
from demo.scenarios import (
    AGENT,
    CASES_SCOPE,
    LIVE_SCOPE,
    SCENARIOS,
    TASK_SCOPES,
    session_key,
)
from demo.session import CONFIG_ENV, DemoConfig

APP = Path(__file__).with_name("app.py")
STALE_AFTER_S = 24 * 3600  # seeded approvals expire 7 days after seeding


class DemoRunning(RuntimeError):
    pass


@contextlib.contextmanager
def lock(directory: Path) -> Iterator[None]:
    """Exclusive lock on the demo directory, released when the process ends however it ends."""
    directory.mkdir(parents=True, exist_ok=True)
    handle = (directory / "demo.lock").open("a+b")
    try:
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise DemoRunning(f"a demo is already running on {directory}") from exc
        yield
    finally:
        handle.close()


def streamlit_command(port: int) -> list[str]:
    """Loopback only (Streamlit's default would let anyone on the network click the buttons),
    and no usage telemetry."""
    return [sys.executable, "-m", "streamlit", "run", str(APP),
            "--server.address", "127.0.0.1", "--server.port", str(port),
            "--server.headless", "true", "--server.fileWatcherType", "none",
            "--browser.gatherUsageStats", "false",
            "--client.toolbarMode", "minimal",  # no "Deploy" button
            "--theme.primaryColor", "#4c8bf5"]  # red is kept for harm done


def open_config(service: Service, asec_db: Path, unprotected_db: Path,
                agent: dict[str, object] | None = None) -> DemoConfig:
    """`agent` is the model configuration for the "Live agent" tab (agent/llm_runner.py); the
    tab gets its own session, recorded with that client and model."""
    task = f"demo-{datetime.now(UTC):%Y%m%dT%H%M%S}"
    # Each task's scope is declared here, by the trusted side, before any agent acts.
    sessions = {}
    for s in SCENARIOS.values():
        if (key := session_key(s)) not in sessions:
            name = task if s.task is None else f"{task}-{s.task}"
            scope = CASES_SCOPE if s.task is None else TASK_SCOPES[s.task]
            sessions[key] = service.open_session(actor_id=s.actor, task_id=name, scope=scope)
    live = None
    if agent is not None:
        credentials = service.open_session(actor_id=AGENT, task_id=f"{task}-live",
                                           client=str(agent["llm"]),
                                           model_id=str(agent["model_id"]), scope=LIVE_SCOPE)
        live = {"credentials": credentials.to_json(),
                "agent": {"toolset": default_domain().toolset_json(), **agent}}
    return DemoConfig(asec_db.resolve(), unprotected_db.resolve(), sessions, live)


def live_agent(model: str) -> dict[str, object]:
    """Raises OSError or LookupError if Ollama or the model is not there."""
    return {"llm": "ollama", "model": model, "model_id": ollama_client.model_id(model),
            "host": ollama_client.DEFAULT_HOST, "temperature": 0.0, "seed": 7}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="angler-demo")
    parser.add_argument("--reset", action="store_true", help="rebuild both databases and exit")
    parser.add_argument("--check", action="store_true",
                        help="preflight before presenting (PASS/FAIL per item) and exit")
    parser.add_argument("--dir", type=Path, default=Path("var/demo"))
    parser.add_argument("--port", type=int, default=8501)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--llm", choices=("ollama",),
                        help="add the Live agent tab (needs the ollama extra and a running model)")
    parser.add_argument("--model", default=ollama_client.DEFAULT_MODEL)
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    asec, unprotected = args.dir / ASEC_DB, args.dir / UNPROTECTED_DB
    try:
        with lock(args.dir):
            if args.check:
                from demo.check import run_checks

                return 0 if run_checks(args.dir, args.port) else 1
            if args.reset or not (asec.is_file() and unprotected.is_file()):
                reset(args.dir)
                print(f"created {asec} and {unprotected}")
            if args.reset:
                return 0
            if time.time() - asec.stat().st_mtime > STALE_AFTER_S:
                print("warning: the demo data is over a day old; approvals expire after 7 days. "
                      "Rebuild with: angler-demo --reset")
            agent = None
            if args.llm:
                try:
                    agent = live_agent(args.model)
                except (OSError, LookupError) as exc:
                    sys.stderr.write(f"cannot use the model: {exc}\n")
                    return 2
            return _serve(asec, unprotected, args.port, open_browser=not args.no_browser,
                          agent=agent)
    except DemoRunning as exc:
        sys.stderr.write(f"{exc}; stop it with Ctrl+C first\n")
        return 2


def _serve(asec: Path, unprotected: Path, port: int, *, open_browser: bool,
           agent: dict[str, object] | None = None) -> int:
    with Service(Pipeline(asec, clock=SystemClock())) as service:
        config = open_config(service, asec, unprotected, agent)
        env = {**os.environ, CONFIG_ENV: config.to_json(), "PYTHONIOENCODING": "utf-8"}
        child = subprocess.Popen(streamlit_command(port), env=env)  # noqa: S603
        url = f"http://127.0.0.1:{port}"
        print(f"demo: {url}  (Ctrl+C to stop)", flush=True)
        try:
            if open_browser:
                time.sleep(3)
                webbrowser.open(url)
            return child.wait()
        except KeyboardInterrupt:
            return 0
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(30)


if __name__ == "__main__":
    sys.exit(main())
