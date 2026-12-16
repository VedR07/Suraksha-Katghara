"""angler-console: host the trusted service and start the web console.

  uv run angler-console                 http://127.0.0.1:8600, Ctrl+C to stop
  uv run angler-console --llm ollama    adds the live agent page

As with the demo, the trusted service (pipeline, controller, every write connection to the ASEC
database) runs in this process and the web server is a child that holds only session keys.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from anglers_guardrail.clock import SystemClock
from anglers_guardrail.llm import ollama_client
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.service.server import Service
from console.server import RESET_EXIT
from demo.launch import DemoRunning, live_agent, lock, open_config
from demo.reset import ASEC_DB, UNPROTECTED_DB, reset
from demo.session import CONFIG_ENV


def _serve_once(asec: Path, unprotected: Path, port: int, agent: dict | None,
                open_browser: bool) -> int:
    with Service(Pipeline(asec, clock=SystemClock())) as service:
        config = open_config(service, asec, unprotected, agent)
        env = {**os.environ, CONFIG_ENV: config.to_json(), "PYTHONIOENCODING": "utf-8"}
        child = subprocess.Popen([sys.executable, "-m", "console.server", str(port)], env=env)  # noqa: S603
        url = f"http://127.0.0.1:{port}"
        print(f"console: {url}  (Ctrl+C to stop)", flush=True)
        try:
            if open_browser:
                time.sleep(1)
                webbrowser.open(url)
            return child.wait()
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(30)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="angler-console")
    parser.add_argument("--dir", type=Path, default=Path("var/console"))
    parser.add_argument("--port", type=int, default=8600)
    parser.add_argument("--keep", action="store_true",
                        help="keep the last run's data instead of starting fresh")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--llm", choices=("ollama",), help="add the live agent page")
    parser.add_argument("--model", default=ollama_client.DEFAULT_MODEL)
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    agent = None
    if args.llm:
        try:
            agent = live_agent(args.model)
        except (OSError, LookupError) as exc:
            sys.stderr.write(f"cannot use the model: {exc}\n")
            return 2
    asec, unprotected = args.dir / ASEC_DB, args.dir / UNPROTECTED_DB
    fresh, open_browser = not args.keep, not args.no_browser
    try:
        with lock(args.dir):
            while True:
                if fresh or not (asec.is_file() and unprotected.is_file()):
                    reset(args.dir)
                code = _serve_once(asec, unprotected, args.port, agent, open_browser)
                if code != RESET_EXIT:
                    return code
                fresh, open_browser = True, False
    except KeyboardInterrupt:
        return 0
    except DemoRunning as exc:
        sys.stderr.write(f"{exc}; stop it with Ctrl+C first\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
