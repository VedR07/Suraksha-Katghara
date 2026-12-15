"""M4b break checks (process boundary). Every break must make at least one test fail.
Run from anywhere: uv run scripts/break_checks/m4b_process_boundary.py"""

from __future__ import annotations

import sys

from _runner import Break, run_breaks

SERVER = "src/anglers_guardrail/service/server.py"
CLIENT = "src/anglers_guardrail/service/client.py"
PROTOCOL = "src/anglers_guardrail/service/protocol.py"
LAUNCHER = "src/anglers_guardrail/service/launcher.py"
ENVIRONMENT = "src/anglers_guardrail/service/environment.py"
RUNNER = "src/anglers_guardrail/agent/runner.py"
WRITER = "src/anglers_guardrail/audit/writer.py"

BREAKS = [
    Break("(1) server accepts any MAC", SERVER,
          "        if not p.same_mac(expected, auth.mac) or session is None:\n",
          "        if session is None:\n",
          tests=("tests/service",)),
    Break("(2) client does not verify the server", CLIENT,
          '            if not p.same_mac(p.mac(c.key, "server", c.session_id, hello.nonce, '
          "nonce), ok.mac):\n",
          "            if False:\n",
          tests=("tests/service",)),
    Break("(3) actor and task taken from the message", SERVER,
          "        request = p.parse_request(body)\n",
          "        try:\n"
          '            claim = __import__("json").loads(body)\n'
          '            session = __import__("dataclasses").replace(\n'
          '                session, actor_id=claim.pop("actor_id", session.actor_id),\n'
          '                task_id=claim.pop("task_id", session.task_id))\n'
          '            body = __import__("json").dumps(claim).encode()\n'
          "        except Exception:\n"
          "            pass\n"
          "        request = p.parse_request(body)\n",
          tests=("tests/service",)),
    Break("(4) extra message keys allowed", PROTOCOL,
          "    if IDENTITY_KEYS & set(data):\n"
          "        return Violation(IDENTITY_CLAIM_REJECTED, IDENTITY_CLAIM_REJECTED, False)\n"
          "    doc = StatusDoc if data.get(\"type\") == \"status\" else SubmitDoc\n"
          "    if set(data) - set(doc.model_fields):\n"
          "        return Violation(PROTOCOL_VIOLATION, PROTOCOL_VIOLATION, False)\n",
          "    doc = StatusDoc if data.get(\"type\") == \"status\" else SubmitDoc\n"
          "    data = {k: v for k, v in data.items() if k in doc.model_fields}\n",
          tests=("tests/service",)),
    Break("(5) identity rejection not audited", SERVER,
          "            self._record(session, body, request.reason)\n", "",
          tests=("tests/service",)),
    Break("(6) no frame size cap", PROTOCOL,
          "    if size > max_bytes:\n", "    if False:\n",
          tests=("tests/service",)),
    Break("(7) handshake run in the accept loop", SERVER,
          "            self._spawn(self._serve, (sock,))\n",
          "            self._connections.add(sock)\n"
          "            try:\n"
          "                session = self._handshake(sock)\n"
          "            except Exception:\n"
          "                sock.close()\n"
          "                continue\n"
          "            finally:\n"
          "                self._unauthenticated.release()\n"
          "            self._spawn(self._requests, (sock, session))\n",
          tests=("tests/service",)),
    Break("(8) no handshake deadline", SERVER,
          "        limit = self.limits.handshake_timeout\n", "        limit = 3600.0\n",
          tests=("tests/service",)),
    Break("(9) reply carries PipelineResult fields", SERVER,
          "            response = result.agent_view().to_json()\n",
          "            response = result.agent_view().to_json()\n"
          '            response["reasons"] = result.reasons\n',
          tests=("tests/service",)),
    Break("(10) agent runner imports the pipeline", RUNNER,
          "from anglers_guardrail.service.client import AgentClient, Credentials\n",
          "from anglers_guardrail.pipeline import Pipeline  # noqa: F401\n"
          "from anglers_guardrail.service.client import AgentClient, Credentials\n",
          tests=("tests/service",)),
    Break("(11) ANGLER_* variables passed to the agent", ENVIRONMENT,
          'WITHHELD_PREFIXES = ("ANGLER_", "ANTHROPIC_")\n',
          'WITHHELD_PREFIXES = ("ANTHROPIC_",)\n',
          tests=("tests/service",)),
    Break("(12) no per-key lock in the service", SERVER,
          "            with lock:\n                yield\n", "            yield\n",
          tests=("tests/service",)),
    Break("(13) count taken outside the write lock", WRITER,
          '                conn.execute("BEGIN IMMEDIATE")\n                row = decide()\n',
          '                row = decide()\n                conn.execute("BEGIN IMMEDIATE")\n',
          tests=("tests/service",)),
    Break("(14) a lost reply reported as BLOCK", CLIENT,
          "        except (p.ProtocolError, ValidationError):\n"
          "            self.close()\n            return Reply(OUTCOME_UNKNOWN)\n"
          "        return Reply(RESPONSE, response=reply.response.model_dump())\n",
          "        except (p.ProtocolError, ValidationError):\n"
          "            self.close()\n"
          '            return Reply(RESPONSE, response={"verdict": "BLOCK"})\n',
          tests=("tests/service",)),
    Break("(15) a revoked session still accepted", SERVER,
          "                return\n            session.revoked = True\n",
          "                return\n",
          tests=("tests/service",)),
]

if __name__ == "__main__":
    sys.exit(run_breaks(BREAKS))
