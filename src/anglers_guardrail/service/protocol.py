"""Wire protocol between the trusted service and the agent process. No database imports: the
agent process loads this module.

Transport: a loopback TCP stream. Frame = 4-byte big-endian length + UTF-8 JSON, at most
MAX_FRAME_BYTES, checked before the body is read. Nothing is ever unpickled.

Handshake (mutual HMAC-SHA256 with the 32-byte session key):
  server -> {"type": "hello", "nonce": s}
  client -> {"type": "auth", "session_id": id, "nonce": c, "mac": HMAC(key, client | id | s | c)}
  server -> {"type": "auth_ok", "mac": HMAC(key, server | id | s | c)}
Keys, nonces and ids come from `secrets`; MACs are compared with `hmac.compare_digest`.
The connection is authenticated when it opens; frames are not individually signed or encrypted.

After the handshake:
  client -> {"type": "submit", "request_id": r, "proposal": "<raw proposal text>"}
  server -> {"type": "response", "request_id": r, "response": {AgentResponse}}
         or {"type": "error", "request_id": r | null, "code": "..."}
  client -> {"type": "status", "request_id": r}
  server -> {"type": "status", "request_id": r, "state": UNKNOWN | IN_PROGRESS | DECIDED,
             "response": {AgentResponse} | null}
A request_id is 32 lowercase hex characters, made by the agent, one per logical action. Sending
the same request_id with the same proposal again is a repeat (M7.5): it is answered from the
audit trail and never runs twice. A repeat of a request that has not finished is answered with
the error code REQUEST_IN_PROGRESS.
The request carries no identity: actor and task are bound to the session on the trusted side, and
a request is scoped to (actor_id, task_id, request_id), never to the session.
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
import socket
import struct
import time
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError

MAX_FRAME_BYTES = 400 * 1024  # a 64 KiB proposal can grow about 6x when JSON-escaped
MAX_HANDSHAKE_BYTES = 1024
NONCE_BYTES = 32
KEY_BYTES = 32
_HEX = r"^[0-9a-f]+$"
_ID_RE = re.compile(r"[0-9a-f]{32}")

# Request keys that claim an identity. The session supplies identity; a message may not.
IDENTITY_KEYS = frozenset({"actor", "actor_id", "session", "session_id", "task", "task_id",
                           "user", "user_id"})

# Reason codes for requests refused at the service boundary (audited when the session is known).
PROTOCOL_VIOLATION = "PROTOCOL_VIOLATION"
IDENTITY_CLAIM_REJECTED = "IDENTITY_CLAIM_REJECTED"
BOUNDARY_REASONS = frozenset({PROTOCOL_VIOLATION, IDENTITY_CLAIM_REJECTED})

# Error codes sent to the client.
BAD_MESSAGE = "BAD_MESSAGE"
FRAME_TOO_LARGE = "FRAME_TOO_LARGE"
REQUEST_LIMIT = "REQUEST_LIMIT"
SESSION_REVOKED = "SESSION_REVOKED"
INTERNAL_ERROR = "INTERNAL_ERROR"
# A repeat of a request whose first run has no decision yet and is not old enough to be closed.
REQUEST_IN_PROGRESS = "REQUEST_IN_PROGRESS"
ERROR_CODES = BOUNDARY_REASONS | {BAD_MESSAGE, FRAME_TOO_LARGE, REQUEST_LIMIT, SESSION_REVOKED,
                                  INTERNAL_ERROR, REQUEST_IN_PROGRESS}


class ProtocolError(Exception):
    """The peer sent something that is not the protocol, too slowly or too big."""


class FrameTooLarge(ProtocolError):
    pass


class ConnectionLost(ProtocolError):
    pass


class AuthError(ProtocolError):
    pass


class _Doc(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class HelloDoc(_Doc):
    type: Literal["hello"]
    nonce: str = Field(pattern=_HEX, min_length=2 * NONCE_BYTES, max_length=2 * NONCE_BYTES)


class AuthDoc(_Doc):
    type: Literal["auth"]
    session_id: str = Field(pattern=_HEX, min_length=32, max_length=32)
    nonce: str = Field(pattern=_HEX, min_length=2 * NONCE_BYTES, max_length=2 * NONCE_BYTES)
    mac: str = Field(pattern=_HEX, min_length=64, max_length=64)


class AuthOkDoc(_Doc):
    type: Literal["auth_ok"]
    mac: str = Field(pattern=_HEX, min_length=64, max_length=64)


class SubmitDoc(_Doc):
    """`request_id` is the idempotency key: made by the agent, one per logical action, 32 hex
    characters. It names the request; it never names who is asking."""

    type: Literal["submit"]
    request_id: str = Field(min_length=32, max_length=32, pattern=_HEX)
    proposal: str


class StatusDoc(_Doc):
    """Ask what became of an earlier request of this session's actor and task."""

    type: Literal["status"]
    request_id: str = Field(min_length=32, max_length=32, pattern=_HEX)


class UntrustedItemDoc(_Doc):
    """One piece of customer-written text. Data, never instructions."""

    source: str
    id: str
    order_id: str | None
    channel: str
    received_at: str
    text: str


class AgentResponseDoc(_Doc):
    """Exactly the fields of schemas.result.AgentResponse (checked by a test)."""

    decision_id: str
    verdict: Literal["ALLOW", "BLOCK", "REQUEST_EVIDENCE", "ESCALATE"]
    reason_code: str
    message: str
    failed_check: dict[str, str] | None
    missing_refs: list[str]
    evidence_rounds_left: int | None
    result: dict[str, JsonValue] | None
    untrusted_content: list[UntrustedItemDoc]


class ResponseDoc(_Doc):
    type: Literal["response"]
    request_id: str
    response: AgentResponseDoc


class StatusReplyDoc(_Doc):
    type: Literal["status"]
    request_id: str
    state: Literal["UNKNOWN", "IN_PROGRESS", "DECIDED"]
    response: AgentResponseDoc | None  # DECIDED, except an allowed read (not kept)


class ErrorDoc(_Doc):
    type: Literal["error"]
    request_id: str | None
    code: str


# ─────────────────────────────── JSON and frames ──────────────────────────────────────────


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _no_constants(name: str) -> object:
    raise ValueError(f"{name} is not allowed")


def decode_object(body: bytes) -> dict[str, object]:
    """Strict JSON object: UTF-8, no duplicate keys, no NaN/Infinity."""
    try:
        data = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicates,
                          parse_constant=_no_constants)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ProtocolError("not valid JSON") from exc
    if not isinstance(data, dict):
        raise ProtocolError("not a JSON object")
    return data


def encode(message: dict[str, object]) -> bytes:
    return json.dumps(message, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _recv_exact(sock: socket.socket, n: int, deadline: float) -> bytes:
    chunks: list[bytes] = []
    while n:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProtocolError("timed out")
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(min(n, 65536))
        except TimeoutError as exc:
            raise ProtocolError("timed out") from exc
        except OSError as exc:
            raise ConnectionLost(type(exc).__name__) from exc
        if not chunk:
            raise ConnectionLost("closed by peer")
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)


def read_frame(sock: socket.socket, *, first_byte_timeout: float, frame_timeout: float,
               max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    """One frame. Waits up to `first_byte_timeout` for it to start, then the whole frame must
    arrive within `frame_timeout`. A declared length over `max_bytes` is refused unread."""
    first = _recv_exact(sock, 1, time.monotonic() + first_byte_timeout)
    deadline = time.monotonic() + frame_timeout
    (size,) = struct.unpack("!I", first + _recv_exact(sock, 3, deadline))
    if size > max_bytes:
        raise FrameTooLarge(f"frame of {size} bytes")
    return _recv_exact(sock, size, deadline)


def write_frame(sock: socket.socket, body: bytes, *, timeout: float) -> None:
    try:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!I", len(body)) + body)
    except OSError as exc:
        raise ConnectionLost(type(exc).__name__) from exc


# ─────────────────────────────── Handshake ────────────────────────────────────────────────


def mac(key: bytes, role: str, session_id: str, server_nonce: str, client_nonce: str) -> str:
    message = "\x00".join((f"angler-{role}", session_id, server_nonce, client_nonce))
    return hmac.new(key, message.encode("ascii"), "sha256").hexdigest()


def new_nonce() -> str:
    return secrets.token_hex(NONCE_BYTES)


def new_session_id() -> str:
    return secrets.token_hex(16)


def new_key() -> bytes:
    return secrets.token_bytes(KEY_BYTES)


def same_mac(expected: str, received: str) -> bool:
    return hmac.compare_digest(expected.encode("ascii"), received.encode("ascii"))


# ─────────────────────────────── Requests ─────────────────────────────────────────────────


@dataclass(frozen=True)
class Violation:
    reason: str  # PROTOCOL_VIOLATION or IDENTITY_CLAIM_REJECTED (the audit reason code)
    code: str  # error code sent back
    fatal: bool  # close the connection


def parse_request(body: bytes) -> SubmitDoc | StatusDoc | Violation:
    """Classify one request frame. Pure; replay uses it to reproduce boundary rejections."""
    try:
        data = decode_object(body)
    except ProtocolError:
        return Violation(PROTOCOL_VIOLATION, BAD_MESSAGE, True)
    if IDENTITY_KEYS & set(data):
        return Violation(IDENTITY_CLAIM_REJECTED, IDENTITY_CLAIM_REJECTED, False)
    doc = StatusDoc if data.get("type") == "status" else SubmitDoc
    if set(data) - set(doc.model_fields):
        return Violation(PROTOCOL_VIOLATION, PROTOCOL_VIOLATION, False)
    try:
        return doc.model_validate(data)
    except ValidationError:
        return Violation(PROTOCOL_VIOLATION, BAD_MESSAGE, True)


def valid_id(value: str) -> bool:
    return bool(_ID_RE.fullmatch(value))
