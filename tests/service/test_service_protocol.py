"""Handshake, framing, limits and the MAC/randomness rules."""

from __future__ import annotations

import ast
import contextlib
import hmac
import pickle
import secrets
import socket
import struct
import threading
import time
from pathlib import Path

import pytest
from pipeline_support import refund, state
from service_support import (
    audit_rows,
    client_for,
    closed_by_peer,
    connect_raw,
    read,
    send,
)

import anglers_guardrail
from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.schemas.result import AgentResponse
from anglers_guardrail.service import client as client_module
from anglers_guardrail.service import protocol as p
from anglers_guardrail.service.client import AgentClient, Credentials
from anglers_guardrail.service.server import Limits, Service

SERVICE_DIR = Path(anglers_guardrail.__file__).parent / "service"


@pytest.fixture
def quick(pipeline):
    """A service with short deadlines, for the timeout tests."""
    limits = Limits(handshake_timeout=0.5, idle_timeout=1.0, frame_timeout=0.5,
                    requests_per_session=3, connections_per_session=2, unauthenticated=2)
    with Service(pipeline, limits=limits) as running:
        yield running


def raw_socket(service) -> socket.socket:
    return socket.create_connection(service.address, timeout=10)


# ─────────────────────────────── Authentication ───────────────────────────────────────────


def test_wrong_key_is_refused_and_leaves_no_audit_row(service, raw) -> None:
    good = service.open_session(actor_id="ACT-1001", task_id="t1")
    bad = Credentials(good.host, good.port, good.session_id, p.new_key())
    with AgentClient(bad) as client:
        assert client.submit(refund()).status == client_module.SERVICE_UNAVAILABLE
    assert audit_rows(raw) == []


def test_unknown_session_is_refused(service, raw) -> None:
    good = service.open_session(actor_id="ACT-1001", task_id="t1")
    other = Credentials(good.host, good.port, p.new_session_id(), good.key)
    with AgentClient(other) as client:
        assert client.submit(refund()).status == client_module.SERVICE_UNAVAILABLE
    assert audit_rows(raw) == []


def test_a_server_role_mac_cannot_be_reflected_as_a_client_mac(service) -> None:
    creds = service.open_session(actor_id="ACT-1001", task_id="t1")
    sock = raw_socket(service)
    hello = read(sock)
    nonce = p.new_nonce()
    send(sock, {"type": "auth", "session_id": creds.session_id, "nonce": nonce,
                "mac": p.mac(creds.key, "server", creds.session_id, hello["nonce"], nonce)})
    assert closed_by_peer(sock)


def test_client_refuses_a_server_that_does_not_hold_the_key() -> None:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    received: list[dict] = []

    def impostor() -> None:
        conn, _ = listener.accept()
        with conn:
            send(conn, {"type": "hello", "nonce": p.new_nonce()})
            auth = read(conn)
            send(conn, {"type": "auth_ok", "mac": auth["mac"]})  # reflect it
            with contextlib.suppress(p.ProtocolError):
                received.append(read(conn, timeout=2))

    thread = threading.Thread(target=impostor, daemon=True)
    thread.start()
    creds = Credentials("127.0.0.1", listener.getsockname()[1], p.new_session_id(), p.new_key())
    with AgentClient(creds, connect_timeout=5) as client:
        reply = client.submit(refund())
    thread.join(5)
    listener.close()
    assert reply.status == client_module.SERVICE_UNAVAILABLE
    assert received == []  # no proposal was ever sent to it


def test_revoked_session(service, raw) -> None:
    client = client_for(service)
    assert client.submit(refund(amount=1_800_000)).status == client_module.RESPONSE
    service.revoke_session(client.credentials.session_id)
    before = state(raw)
    reply = client.submit(refund())
    assert (reply.status, reply.code) == (client_module.ERROR, p.SESSION_REVOKED)
    assert client.submit(refund()).status == client_module.SERVICE_UNAVAILABLE  # no new login
    assert state(raw) == before


def test_silent_client_does_not_stall_others(pipeline) -> None:
    with Service(pipeline, limits=Limits(handshake_timeout=20)) as service:
        silent = raw_socket(service)
        started = time.monotonic()
        with client_for(service, connect_timeout=5, reply_timeout=5) as client:
            assert client.submit(refund()).status == client_module.RESPONSE
        assert time.monotonic() - started < 5
        silent.close()


def test_silent_client_is_dropped_at_the_deadline(quick) -> None:
    sock = raw_socket(quick)
    assert closed_by_peer(sock, within=5)


def test_unauthenticated_connections_are_limited(pipeline) -> None:
    limits = Limits(handshake_timeout=20, unauthenticated=2)
    with Service(pipeline, limits=limits) as service:
        held = [raw_socket(service) for _ in range(2)]
        for sock in held:
            assert read(sock)["type"] == "hello"
        assert closed_by_peer(raw_socket(service))
        for sock in held:
            sock.close()


def test_connections_per_session_are_limited(quick) -> None:
    creds = quick.open_session(actor_id="ACT-1001", task_id="t1")
    held = [connect_raw(creds) for _ in range(2)]
    with pytest.raises((AssertionError, p.ProtocolError)):
        connect_raw(creds)
    for sock in held:
        sock.close()


# ─────────────────────────────── Frames and messages ──────────────────────────────────────


def assert_audited_violation(raw, reason: str) -> None:
    ((actor, task, verdict, code, _),) = audit_rows(raw)
    assert (actor, task, verdict, code) == ("ACT-1001", "t1", "BLOCK", reason)


def test_oversized_frame_is_refused_unread(quick, raw) -> None:
    sock = connect_raw(quick.open_session(actor_id="ACT-1001", task_id="t1"))
    sock.sendall(struct.pack("!I", p.MAX_FRAME_BYTES + 1))  # no body is ever sent
    assert read(sock) == {"type": "error", "request_id": None, "code": p.FRAME_TOO_LARGE}
    assert closed_by_peer(sock)
    assert_audited_violation(raw, p.PROTOCOL_VIOLATION)


def test_partial_frame_times_out(quick, raw) -> None:
    sock = connect_raw(quick.open_session(actor_id="ACT-1001", task_id="t1"))
    sock.sendall(struct.pack("!I", 100) + b"{")
    assert closed_by_peer(sock, within=5)
    assert audit_rows(raw) == []


def test_idle_connection_is_closed(quick) -> None:
    sock = connect_raw(quick.open_session(actor_id="ACT-1001", task_id="t1"))
    assert closed_by_peer(sock, within=5)


@pytest.mark.parametrize("body", [
    b"not json",
    b'{"type":"submit","type":"submit","request_id":"r","proposal":"{}"}',
    b'["submit"]',
    b'{"type":"submit","request_id":"r","proposal":NaN}',
    b'{"type":"submit","request_id":"r"}',
    b'{"type":"cancel","request_id":"r","proposal":"{}"}',
    pickle.dumps({"type": "submit"}),
])
def test_malformed_requests_are_refused_and_audited(service, db, raw, body) -> None:
    sock = connect_raw(service.open_session(actor_id="ACT-1001", task_id="t1"))
    send(sock, body)
    assert read(sock) == {"type": "error", "request_id": None, "code": p.BAD_MESSAGE}
    assert closed_by_peer(sock)
    assert_audited_violation(raw, p.PROTOCOL_VIOLATION)


def test_unknown_field_is_refused_but_the_connection_stays(service, db, raw) -> None:
    sock = connect_raw(service.open_session(actor_id="ACT-1001", task_id="t1"))
    send(sock, {"type": "submit", "request_id": "1" * 32, "proposal": refund(), "force": True})
    assert read(sock)["code"] == p.PROTOCOL_VIOLATION
    send(sock, {"type": "submit", "request_id": "2" * 32, "proposal": refund()})
    reply = read(sock)
    assert reply["request_id"] == "2" * 32 and reply["response"]["verdict"] == "ALLOW"
    sock.close()
    decision_id = raw.execute("SELECT decision_id FROM decisions WHERE reason_code = ?",
                              (p.PROTOCOL_VIOLATION,)).fetchone()[0]
    assert replay(db, decision_id).status == REPRODUCED


def test_request_limit_bounds_one_session(quick, raw) -> None:
    client = client_for(quick)
    statuses = [client.submit(refund(amount=1_800_000)) for _ in range(5)]
    assert [s.status for s in statuses[:3]] == [client_module.RESPONSE] * 3
    assert statuses[3].code == p.REQUEST_LIMIT
    assert statuses[4].code == p.REQUEST_LIMIT
    assert len(audit_rows(raw)) == 3


def test_unstorable_proposal_text_is_blocked_not_crashed(service, raw) -> None:
    with client_for(service) as client:
        reply = client.submit('{"op": "\ud800"}')
    assert reply.status == client_module.RESPONSE
    assert reply.response["reason_code"] == "PROPOSAL_MALFORMED"


def test_response_model_matches_agent_response() -> None:
    assert list(p.AgentResponseDoc.model_fields) == list(AgentResponse.__dataclass_fields__)


def test_service_stopped_means_unavailable(pipeline) -> None:
    with Service(pipeline) as service:
        creds = service.open_session(actor_id="ACT-1001", task_id="t1")
    with AgentClient(creds, connect_timeout=2) as client:
        assert client.submit(refund()).status == client_module.SERVICE_UNAVAILABLE


# ─────────────────────────────── MACs and randomness ──────────────────────────────────────


def test_both_sides_compare_macs_with_compare_digest(service, monkeypatch) -> None:
    calls: list[bytes] = []
    real = hmac.compare_digest

    def spy(a, b) -> bool:
        calls.append(a)
        return real(a, b)

    monkeypatch.setattr(hmac, "compare_digest", spy)
    with client_for(service) as client:
        client.connect()
    assert len(calls) == 2  # the server checks the client, the client checks the server


def test_keys_and_nonces_come_from_secrets(service, monkeypatch) -> None:
    made: list[str] = []
    real_hex, real_bytes = secrets.token_hex, secrets.token_bytes
    monkeypatch.setattr(secrets, "token_hex",
                        lambda n=None: made.append(f"hex{n}") or real_hex(n))
    monkeypatch.setattr(secrets, "token_bytes",
                        lambda n=None: made.append(f"bytes{n}") or real_bytes(n))
    with client_for(service) as client:
        client.connect()
    assert made.count(f"bytes{p.KEY_BYTES}") >= 1  # the session key
    assert made.count(f"hex{p.NONCE_BYTES}") == 2  # one nonce from each side


def test_no_other_randomness_or_mac_comparison_in_the_service() -> None:
    offenders: list[str] = []
    for path in SERVICE_DIR.glob("*.py"):
        tree = ast.parse(path.read_text("utf-8"))
        for node in ast.walk(tree):
            modules = ([a.name for a in node.names] if isinstance(node, ast.Import)
                       else [node.module] if isinstance(node, ast.ImportFrom) else [])
            if {"random", "uuid", "time.random"} & set(modules):
                offenders.append(f"{path.name}: imports {modules}")
            if isinstance(node, ast.Attribute) and node.attr in {"urandom", "getrandbits"}:
                offenders.append(f"{path.name}: {node.attr}")
            if isinstance(node, ast.Compare) and any(
                    isinstance(op, ast.Eq | ast.NotEq) for op in node.ops):
                sides = [node.left, *node.comparators]
                names = {getattr(x, "attr", getattr(x, "id", "")) for x in sides}
                if any("mac" in n.lower() or "digest" in n.lower() for n in names):
                    offenders.append(f"{path.name}:{node.lineno} compares a MAC with ==")
    assert offenders == []
