"""Agent-side client. Loaded in the untrusted process: imports the protocol only.

The client authenticates the server too, so a process squatting on the port cannot impersonate
the service. A reply is reported as it is; a lost reply is OUTCOME_UNKNOWN, never ALLOW or
BLOCK: the action may or may not have happened.
"""

from __future__ import annotations

import secrets
import socket
from dataclasses import dataclass

from pydantic import ValidationError

from anglers_guardrail.service import protocol as p

RESPONSE = "RESPONSE"
ERROR = "ERROR"  # the service refused the request: nothing was done
OUTCOME_UNKNOWN = "OUTCOME_UNKNOWN"  # sent, but no usable reply: assume neither way
SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"  # never sent: nothing ran


@dataclass(frozen=True)
class Credentials:
    host: str
    port: int
    session_id: str
    key: bytes

    def to_json(self) -> dict[str, object]:
        return {"host": self.host, "port": self.port, "session_id": self.session_id,
                "key": self.key.hex()}

    @classmethod
    def from_json(cls, data: dict[str, object]) -> Credentials:
        return cls(str(data["host"]), int(data["port"]), str(data["session_id"]),
                   bytes.fromhex(str(data["key"])))


@dataclass(frozen=True)
class Reply:
    status: str
    response: dict[str, object] | None = None
    code: str | None = None

    def to_json(self) -> dict[str, object]:
        return {"status": self.status, "code": self.code, "response": self.response}


@dataclass(frozen=True)
class StatusReply:
    """The answer to a status query. `status` is RESPONSE, ERROR, OUTCOME_UNKNOWN or
    SERVICE_UNAVAILABLE as for a Reply; `state` (UNKNOWN, IN_PROGRESS or DECIDED) is set only
    with RESPONSE."""

    status: str
    state: str | None = None
    response: dict[str, object] | None = None
    code: str | None = None


class AgentClient:
    def __init__(self, credentials: Credentials, *, connect_timeout: float = 10.0,
                 reply_timeout: float = 60.0) -> None:
        self.credentials = credentials
        self.connect_timeout = connect_timeout
        self.reply_timeout = reply_timeout
        self._sock: socket.socket | None = None

    def connect(self) -> None:
        """Connect and run the mutual handshake. Raises ProtocolError/OSError."""
        c = self.credentials
        sock = socket.create_connection((c.host, c.port), timeout=self.connect_timeout)
        try:
            hello = p.HelloDoc.model_validate(p.decode_object(self._read(sock)))
            nonce = p.new_nonce()
            p.write_frame(sock, p.encode({
                "type": "auth", "session_id": c.session_id, "nonce": nonce,
                "mac": p.mac(c.key, "client", c.session_id, hello.nonce, nonce)}),
                timeout=self.connect_timeout)
            ok = p.AuthOkDoc.model_validate(p.decode_object(self._read(sock)))
            if not p.same_mac(p.mac(c.key, "server", c.session_id, hello.nonce, nonce), ok.mac):
                raise p.AuthError("the server does not hold the session key")
        except ValidationError as exc:
            sock.close()
            raise p.AuthError("bad handshake message") from exc
        except BaseException:
            sock.close()
            raise
        self._sock = sock

    def _read(self, sock: socket.socket) -> bytes:
        return p.read_frame(sock, first_byte_timeout=self.connect_timeout,
                            frame_timeout=self.connect_timeout,
                            max_bytes=p.MAX_HANDSHAKE_BYTES)

    def close(self) -> None:
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def __enter__(self) -> AgentClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _exchange(self, body: bytes) -> dict[str, object] | Reply:
        """Send one frame and read the answer. A Reply means no usable answer. Never raises."""
        if self._sock is None:
            try:
                self.connect()
            except (p.ProtocolError, OSError):
                return Reply(SERVICE_UNAVAILABLE)
        if len(body) > p.MAX_FRAME_BYTES:
            return Reply(ERROR, code=p.FRAME_TOO_LARGE)  # not sent
        try:
            p.write_frame(self._sock, body, timeout=self.reply_timeout)
            data = p.decode_object(p.read_frame(
                self._sock, first_byte_timeout=self.reply_timeout,
                frame_timeout=self.reply_timeout))
            if data.get("type") == "error":
                err = p.ErrorDoc.model_validate(data)
                if err.code == p.INTERNAL_ERROR:
                    return Reply(OUTCOME_UNKNOWN, code=err.code)
                if err.code not in p.ERROR_CODES:
                    raise p.ProtocolError("unknown error code")
                if err.code in (p.BAD_MESSAGE, p.FRAME_TOO_LARGE, p.REQUEST_LIMIT,
                                p.SESSION_REVOKED):
                    self.close()
                return Reply(ERROR, code=err.code)
        except (p.ProtocolError, ValidationError, OSError):
            self.close()
            return Reply(OUTCOME_UNKNOWN)
        return data

    def submit(self, proposal: str, *, request_id: str | None = None) -> Reply:
        """Send one raw proposal under a request_id (one per logical action; send the same one
        again to repeat that action). Never raises."""
        request_id = secrets.token_hex(16) if request_id is None else request_id
        out = self._exchange(p.encode({"type": "submit", "request_id": request_id,
                                       "proposal": proposal}))
        if isinstance(out, Reply):
            return out
        try:
            reply = p.ResponseDoc.model_validate(out)
            if reply.request_id != request_id:
                raise p.ProtocolError("reply to another request")
        except (p.ProtocolError, ValidationError):
            self.close()
            return Reply(OUTCOME_UNKNOWN)
        return Reply(RESPONSE, response=reply.response.model_dump())

    def status(self, request_id: str) -> StatusReply:
        """Ask what became of an earlier request. Never raises."""
        out = self._exchange(p.encode({"type": "status", "request_id": request_id}))
        if isinstance(out, Reply):
            return StatusReply(out.status, code=out.code)
        try:
            reply = p.StatusReplyDoc.model_validate(out)
            if reply.request_id != request_id:
                raise p.ProtocolError("reply to another request")
        except (p.ProtocolError, ValidationError):
            self.close()
            return StatusReply(OUTCOME_UNKNOWN)
        return StatusReply(RESPONSE, state=reply.state,
                           response=None if reply.response is None
                           else reply.response.model_dump())
