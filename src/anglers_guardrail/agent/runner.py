"""The agent process (M4b): submits proposals to the trusted service and prints what it gets
back. The LLM agent replaces the proposal source in M7.

stdin, line 1: the session credentials (JSON); each further non-empty line: one raw proposal.
This process is given no database path, handle or credential.
"""

from __future__ import annotations

import json
import sys

from anglers_guardrail.service.client import AgentClient, Credentials


def run(lines: list[str], out) -> int:
    credentials = Credentials.from_json(json.loads(lines[0]))
    with AgentClient(credentials) as client:
        for n, proposal in enumerate((ln for ln in lines[1:] if ln.strip()), 1):
            reply = client.submit(proposal)
            out.write(f"[{n}] proposal: {proposal}\n")
            out.write(f"    reply:    {json.dumps(reply.to_json(), ensure_ascii=False)}\n")
            out.flush()
    return 0


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8")
    return run(sys.stdin.read().split("\n"), sys.stdout)


if __name__ == "__main__":
    sys.exit(main())
