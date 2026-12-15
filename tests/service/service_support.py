"""Helpers for the M4b service tests: clients, and a raw authenticated socket for sending what
the real client never would."""

from __future__ import annotations

import socket
import time

from anglers_guardrail.service import protocol as p
from anglers_guardrail.service.client import AgentClient, Credentials
from anglers_guardrail.service.server import Service


def client_for(service: Service, actor: str = "ACT-1001", task: str = "t1", *,
               scope=None, **kw) -> AgentClient:
    """`scope` is only for tests marked real_scope; the others get the broad test scope."""
    given = {} if scope is None else {"scope": scope}
    return AgentClient(service.open_session(actor_id=actor, task_id=task, **given), **kw)


def read(sock: socket.socket, timeout: float = 10.0) -> dict:
    return p.decode_object(p.read_frame(sock, first_byte_timeout=timeout,
                                        frame_timeout=timeout))


def send(sock: socket.socket, message: dict | bytes) -> None:
    body = message if isinstance(message, bytes) else p.encode(message)
    p.write_frame(sock, body, timeout=10.0)


def connect_raw(credentials: Credentials) -> socket.socket:
    """A socket that has completed the handshake."""
    sock = socket.create_connection((credentials.host, credentials.port), timeout=10)
    hello = read(sock)
    nonce = p.new_nonce()
    send(sock, {"type": "auth", "session_id": credentials.session_id, "nonce": nonce,
                "mac": p.mac(credentials.key, "client", credentials.session_id, hello["nonce"],
                             nonce)})
    assert read(sock)["type"] == "auth_ok"
    return sock


def closed_by_peer(sock: socket.socket, within: float = 5.0) -> bool:
    sock.settimeout(within)
    try:
        while True:
            if not sock.recv(65536):
                return True
    except TimeoutError:
        return False
    except OSError:
        return True


def wait_until(condition, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, "condition not reached"
        time.sleep(0.02)


def audit_rows(raw) -> list[tuple]:
    return raw.execute(
        "SELECT r.actor_id, r.task_id, d.final_verdict, d.reason_code, r.proposal_raw "
        "FROM pipeline_runs AS r LEFT JOIN decisions AS d USING (decision_id) "
        "ORDER BY r.rowid").fetchall()
