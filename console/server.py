"""The console's web server: standard library only, loopback only.

A browser page from another site must not be able to drive it, so every request must name this
server in `Host` (DNS rebinding) and every POST must carry `X-Console` with a JSON body, which a
cross-origin page cannot send without a preflight that is never answered.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from console.api import Console
from demo.session import CONFIG_ENV, DemoConfig

log = logging.getLogger("console")
STATIC = Path(__file__).with_name("static")
FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
         "/app.js": ("app.js", "text/javascript")}
MAX_BODY = 100_000
RESET_EXIT = 3  # the launcher rebuilds the databases and starts the console again
CSP = ("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
       " base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, console: Console, port: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.console = console
        self.reset_requested = False

    @property
    def hosts(self) -> set[str]:
        port = self.server_address[1]
        return {f"127.0.0.1:{port}", f"localhost:{port}"}


class Handler(BaseHTTPRequestHandler):
    server: Server

    def log_message(self, format: str, *args: object) -> None:
        pass

    def _send(self, status: HTTPStatus, body: bytes, kind: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, value: object, status: HTTPStatus = HTTPStatus.OK) -> None:
        self._send(status, json.dumps(value, ensure_ascii=False, default=str).encode(),
                   "application/json")

    def _fail(self, status: HTTPStatus, message: str) -> None:
        self._json({"error": message}, status)

    def _host_ok(self) -> bool:
        if self.headers.get("Host") in self.server.hosts:
            return True
        self._fail(HTTPStatus.FORBIDDEN, "unknown host")
        return False

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            return
        url = urlsplit(self.path)
        if url.path in FILES:
            name, kind = FILES[url.path]
            self._send(HTTPStatus.OK, (STATIC / name).read_bytes(), kind)
            return
        c = self.server.console
        query = parse_qs(url.query)
        routes = {
            "/api/bootstrap": c.bootstrap,
            "/api/records": c.records,
            "/api/decisions": c.decisions,
            "/api/policies": c.policies,
            "/api/decision": lambda: c.decision(query.get("id", [""])[0]),
            "/api/results": lambda: {"scripted": c.case_results, "agent": c.agent_runs},
        }
        if url.path not in routes:
            self._fail(HTTPStatus.NOT_FOUND, "not found")
            return
        self._run(routes[url.path])

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            return
        if (self.headers.get("X-Console") != "1"
                or self.headers.get("Content-Type") != "application/json"):
            self._fail(HTTPStatus.FORBIDDEN, "request not from the console")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= MAX_BODY:
                raise ValueError
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            self._fail(HTTPStatus.BAD_REQUEST, "bad request body")
            return
        c = self.server.console
        routes = {
            "/api/submit": lambda: c.submit(str(body.get("identity")), str(body.get("proposal"))),
            "/api/case": lambda: c.run_case(str(body.get("id"))),
            "/api/replay": lambda: c.replay(str(body.get("id"))),
            "/api/verify": c.verify,
            "/api/reset": self._reset,
        }
        if self.path == "/api/agent":
            self._stream(body)
            return
        if self.path not in routes:
            self._fail(HTTPStatus.NOT_FOUND, "not found")
            return
        self._run(routes[self.path])

    def _stream(self, body: dict) -> None:
        """One JSON object per line, sent as the agent produces them; the close ends it."""
        c = self.server.console
        try:
            events = (c.run_case_agent(str(body["case"])) if "case" in body else
                      c.run_agent(str(body.get("task", "")), str(body.get("identity"))))
            first = next(events)
        except ValueError as exc:
            self._fail(HTTPStatus.BAD_REQUEST, str(exc))
            return
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        event = first
        while event is not None:
            self.wfile.write(json.dumps(event, ensure_ascii=False, default=str).encode() + b"\n")
            self.wfile.flush()
            event = next(events, None)

    def _reset(self) -> dict:
        self.server.reset_requested = True
        threading.Timer(0.3, self.server.shutdown).start()  # after this reply has gone
        return {"resetting": True}

    def _run(self, action) -> None:
        try:
            self._json(action())
        except ValueError as exc:
            self._fail(HTTPStatus.BAD_REQUEST, str(exc))
        except Exception as exc:  # shown on screen; nothing is retried
            log.exception("request failed")
            self._fail(HTTPStatus.INTERNAL_SERVER_ERROR, f"{type(exc).__name__}: {exc}"[:300])


def main() -> int:
    config = DemoConfig.from_json(os.environ[CONFIG_ENV])
    server = Server(Console(config), int(sys.argv[1]))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        server.server_close()
    return RESET_EXIT if server.reset_requested else 0


if __name__ == "__main__":
    sys.exit(main())
