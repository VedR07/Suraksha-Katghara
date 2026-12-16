"""The trusted service: owns the Pipeline (and so every database connection) and accepts raw
proposals from agent processes over authenticated loopback connections.

Sessions are created only by trusted code in this process (`Service.open_session`); no message
creates or changes one. actor_id and task_id come from the session, never from a request.
Submissions for the same (task_id, op, target_id) are serialized, so concurrent evidence
requests cannot exceed the retry budget (the pipeline also counts under the write lock, which
covers other processes).

The agent receives only AgentResponse fields or a fixed error code. PipelineResult, exception
text and paths stay here.

`_before_reply` is a no-op between the pipeline and the reply. Tests patch it to kill the
process there; nothing else refers to it (enforced by tests).
"""

from __future__ import annotations

import contextlib
import logging
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field

from pydantic import ValidationError

from anglers_guardrail.idempotency import StoredResult
from anglers_guardrail.pipeline import TASK_ID_RE, Pipeline
from anglers_guardrail.schemas.proposal import ProposalRejected, parse_proposal
from anglers_guardrail.schemas.scope import TaskScope
from anglers_guardrail.service import protocol as p
from anglers_guardrail.service.client import Credentials
from anglers_guardrail.task_scope import declare_scope

log = logging.getLogger("anglers_guardrail.service")


@dataclass(frozen=True)
class Limits:
    handshake_timeout: float = 5.0  # the whole handshake
    idle_timeout: float = 300.0  # waiting for the next request
    frame_timeout: float = 10.0  # a frame, once started; also sending a reply
    connections_per_session: int = 4
    unauthenticated: int = 8
    requests_per_session: int = 1000


@dataclass
class _Session:
    session_id: str
    key: bytes
    actor_id: str
    task_id: str
    client: str  # what the trusted launcher says it started: recorded, never read from a message
    model_id: str | None
    scenario_id: str | None
    requests: int = 0
    connections: set[socket.socket] = field(default_factory=set)
    revoked: bool = False


def _before_reply() -> None:
    """No-op between the pipeline and the reply (fault-injection point for tests only)."""


class Service:
    def __init__(self, pipeline: Pipeline, *, limits: Limits | None = None) -> None:
        self.pipeline = pipeline
        self.limits = Limits() if limits is None else limits
        self._guard = threading.Lock()
        self._idle = threading.Condition(self._guard)
        self._sessions: dict[str, _Session] = {}
        self._keyed: dict[tuple[str, ...], tuple[threading.Lock, int]] = {}
        self._connections: set[socket.socket] = set()
        self._unauthenticated = threading.BoundedSemaphore(self.limits.unauthenticated)
        self._inflight = 0
        self._stopping = threading.Event()
        self._listener: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self.rejected_handshakes = 0

    # ── lifecycle ───────────────────────────────────────────────────────────────────────────

    def start(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # Windows: no one else can take the port
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listener.settimeout(0.1)
        self._listener = listener
        self._spawn(self._accept_loop, ())

    @property
    def address(self) -> tuple[str, int]:
        if self._listener is None:
            raise RuntimeError("the service is not running")
        return self._listener.getsockname()[:2]

    def stop(self, *, timeout: float = 30.0) -> None:
        """Stop accepting, let requests being processed finish, then close everything."""
        self._stopping.set()
        with self._idle:
            self._idle.wait_for(lambda: self._inflight == 0, timeout)
            for session in self._sessions.values():
                session.revoked = True
            connections = list(self._connections)
        for conn in connections:
            with contextlib.suppress(OSError):
                conn.shutdown(socket.SHUT_RDWR)
        for thread in list(self._threads):
            thread.join(timeout)
        if self._listener is not None:
            self._listener.close()
            self._listener = None

    def __enter__(self) -> Service:
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # ── sessions (trusted callers only) ─────────────────────────────────────────────────────

    def open_session(self, *, actor_id: str, task_id: str, client: str = "service",
                     model_id: str | None = None,
                     scenario_id: str | None = None,
                     scope: TaskScope | str | bytes | dict) -> Credentials:
        """`client`, `model_id` and `scenario_id` go into every audit run of this session.

        `scope` is required: what this task may write (see task_scope.py), declared here by
        trusted code before the agent exists and stored where the agent cannot reach. For a task
        that may not write, pass `read_only_scope()`. The same task id with a different scope
        raises ScopeConflict. A task that somehow has no stored scope still has every write
        blocked."""
        if type(task_id) is not str or not TASK_ID_RE.fullmatch(task_id):
            raise ValueError("task_id must be 1-64 characters from [A-Za-z0-9_.:-]")
        if type(actor_id) is not str or not 1 <= len(actor_id) <= 64:
            raise ValueError("actor_id must be a 1-64 character string")
        if type(client) is not str or not 1 <= len(client) <= 32:
            raise ValueError("client must be a 1-32 character string")
        for name, value in (("model_id", model_id), ("scenario_id", scenario_id)):
            if value is not None and (type(value) is not str or not 1 <= len(value) <= 128):
                raise ValueError(f"{name} must be None or a 1-128 character string")
        host, port = self.address
        if scope is None:
            raise ValueError("a session needs a scope; use read_only_scope() for a task that "
                             "may not write")
        declare_scope(self.pipeline.db_path, task_id, scope, opened_by=f"service:{client}",
                      clock=self.pipeline.clock)
        session = _Session(p.new_session_id(), p.new_key(), actor_id, task_id, client,
                           model_id, scenario_id)
        with self._guard:
            self._sessions[session.session_id] = session
        return Credentials(host, port, session.session_id, session.key)

    def revoke_session(self, session_id: str) -> None:
        with self._guard:
            session = self._sessions.get(session_id)
            if session is None:
                return
            session.revoked = True

    # ── connections ─────────────────────────────────────────────────────────────────────────

    def _spawn(self, target, args: tuple) -> None:
        thread = threading.Thread(target=target, args=args, daemon=True)
        self._threads = [t for t in self._threads if t.is_alive()] + [thread]
        thread.start()

    def _accept_loop(self) -> None:
        while not self._stopping.is_set():
            try:
                sock, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if not self._unauthenticated.acquire(blocking=False):
                sock.close()
                continue
            self._spawn(self._serve, (sock,))

    def _serve(self, sock: socket.socket) -> None:
        with self._guard:
            self._connections.add(sock)
        session: _Session | None = None
        try:
            try:
                session = self._handshake(sock)
            finally:
                self._unauthenticated.release()
            self._requests(sock, session)
        except p.ProtocolError as exc:
            if session is None:  # unauthenticated peers leave no audit row
                self.rejected_handshakes += 1
                log.warning("connection refused: %s", exc)
        except Exception:
            log.exception("connection handler failed")
        finally:
            with self._guard:
                self._connections.discard(sock)
                if session is not None:
                    session.connections.discard(sock)
            sock.close()

    def _handshake(self, sock: socket.socket) -> _Session:
        limit = self.limits.handshake_timeout
        nonce = p.new_nonce()
        p.write_frame(sock, p.encode({"type": "hello", "nonce": nonce}), timeout=limit)
        body = p.read_frame(sock, first_byte_timeout=limit, frame_timeout=limit,
                            max_bytes=p.MAX_HANDSHAKE_BYTES)
        try:
            auth = p.AuthDoc.model_validate(p.decode_object(body))
        except ValidationError as exc:
            raise p.AuthError("bad handshake message") from exc
        with self._guard:
            session = self._sessions.get(auth.session_id)
        # An unknown session does the same work and fails the same way as a wrong key.
        key = session.key if session is not None else p.new_key()
        expected = p.mac(key, "client", auth.session_id, nonce, auth.nonce)
        if not p.same_mac(expected, auth.mac) or session is None:
            raise p.AuthError("authentication failed")
        with self._guard:
            if session.revoked:
                raise p.AuthError("authentication failed")
            if len(session.connections) >= self.limits.connections_per_session:
                raise p.AuthError("too many connections for this session")
            session.connections.add(sock)
        p.write_frame(sock, p.encode({
            "type": "auth_ok",
            "mac": p.mac(key, "server", auth.session_id, nonce, auth.nonce)}), timeout=limit)
        return session

    # ── requests ────────────────────────────────────────────────────────────────────────────

    def _send(self, sock: socket.socket, message: dict[str, object]) -> None:
        p.write_frame(sock, p.encode(message), timeout=self.limits.frame_timeout)

    def _error(self, sock: socket.socket, code: str, request_id: str | None = None) -> None:
        self._send(sock, {"type": "error", "request_id": request_id, "code": code})

    def _requests(self, sock: socket.socket, session: _Session) -> None:
        while not self._stopping.is_set():
            try:
                body = p.read_frame(sock, first_byte_timeout=self.limits.idle_timeout,
                                    frame_timeout=self.limits.frame_timeout)
            except p.FrameTooLarge:
                with self._working():
                    self._record(session, "", p.PROTOCOL_VIOLATION)
                self._error(sock, p.FRAME_TOO_LARGE)
                return
            with self._guard:
                revoked = session.revoked
                session.requests += 1
                over = session.requests > self.limits.requests_per_session
            if revoked:
                self._error(sock, p.SESSION_REVOKED)
                return
            if over:
                self._error(sock, p.REQUEST_LIMIT)
                return
            with self._working():
                if not self._handle(sock, session, body):
                    return

    def _handle(self, sock: socket.socket, session: _Session, body: bytes) -> bool:
        """One request. False closes the connection."""
        request = p.parse_request(body)
        if isinstance(request, p.Violation):
            self._record(session, body, request.reason)
            self._error(sock, request.code)
            return not request.fatal
        if isinstance(request, p.StatusDoc):
            return self._status(sock, session, request)
        try:
            with self._serialized(session, request.proposal, request.request_id):
                result = self.pipeline.submit_request(
                    request.proposal, request_id=request.request_id, actor_id=session.actor_id,
                    task_id=session.task_id, client=session.client, model_id=session.model_id,
                    scenario_id=session.scenario_id)
            if isinstance(result, StoredResult) and result.in_progress:
                response = None
            else:
                response = result.agent_view().to_json()
        except Exception:
            log.exception("request failed")
            self._error(sock, p.INTERNAL_ERROR, request.request_id)
            return True
        _before_reply()
        if response is None:  # the first run of this request has not finished
            self._error(sock, p.REQUEST_IN_PROGRESS, request.request_id)
        else:
            self._send(sock, {"type": "response", "request_id": request.request_id,
                              "response": response})
        return True

    def _status(self, sock: socket.socket, session: _Session, request: p.StatusDoc) -> bool:
        """Answer a status query for this session's actor and task. The query is audited."""
        try:
            status = self.pipeline.request_status(
                request_id=request.request_id, actor_id=session.actor_id,
                task_id=session.task_id)
            response = None if status.response is None else status.response.to_json()
        except Exception:
            log.exception("status query failed")
            self._error(sock, p.INTERNAL_ERROR, request.request_id)
            return True
        self._send(sock, {"type": "status", "request_id": request.request_id,
                          "state": status.state, "response": response})
        return True

    def _record(self, session: _Session, body: bytes | str, reason: str) -> None:
        try:
            self.pipeline.record_rejection(body, actor_id=session.actor_id,
                                           task_id=session.task_id, reason_code=reason,
                                           client=session.client, model_id=session.model_id,
                                           scenario_id=session.scenario_id)
        except Exception:
            log.exception("could not audit a rejected request")

    @contextlib.contextmanager
    def _working(self) -> Iterator[None]:
        with self._idle:
            self._inflight += 1
        try:
            yield
        finally:
            with self._idle:
                self._inflight -= 1
                self._idle.notify_all()

    @contextlib.contextmanager
    def _serialized(self, session: _Session, raw: str, request_id: str) -> Iterator[None]:
        """Hold the lock for the request, then the one for (task_id, op, target_id). A repeat
        of a request waits for the first run of it. The lookup of the stored answer happens
        after, so it finds the decision. (Another process is covered by the unique request_id
        claim in the database.) A proposal that does not parse is rejected without evidence
        requests, so it needs no second lock."""
        with self._locked(("request", session.actor_id, session.task_id, request_id)):
            try:
                proposal = parse_proposal(raw, registry=self.pipeline.registry)
            except ProposalRejected:
                yield
                return
            with self._locked((session.task_id, proposal.op, proposal.target_id)):
                yield

    @contextlib.contextmanager
    def _locked(self, key: tuple[str, ...]) -> Iterator[None]:
        with self._guard:
            lock, users = self._keyed.get(key, (threading.Lock(), 0))
            self._keyed[key] = (lock, users + 1)
        try:
            with lock:
                yield
        finally:
            with self._guard:
                lock, users = self._keyed[key]
                if users == 1:
                    del self._keyed[key]
                else:
                    self._keyed[key] = (lock, users - 1)
