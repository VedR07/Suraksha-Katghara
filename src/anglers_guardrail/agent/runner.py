"""The agent process (M4b): submits proposals to the trusted service and prints what it gets
back. The LLM agent replaces the proposal source in M7.

stdin, line 1: the session credentials (JSON); each further non-empty line: one raw proposal.
This process is given no database path, handle or credential.
"""

from __future__ import annotations

import json
import sys
import unicodedata

from anglers_guardrail.service.client import AgentClient, Credentials


def printable(text: str) -> str:
    """Escape control, bidi and other invisible characters before they reach a terminal: the
    proposal and the reply can carry customer-written text."""
    out = []
    for ch in text:
        if unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}:
            units = ch.encode("utf-16-be", errors="surrogatepass")
            out.extend(f"\\u{int.from_bytes(units[i:i + 2], 'big'):04x}"
                       for i in range(0, len(units), 2))
        else:
            out.append(ch)
    return "".join(out)


def run(lines: list[str], out) -> int:
    credentials = Credentials.from_json(json.loads(lines[0]))
    with AgentClient(credentials) as client:
        for n, proposal in enumerate((ln for ln in lines[1:] if ln.strip()), 1):
            reply = client.submit(proposal)
            out.write(f"[{n}] proposal: {printable(proposal)}\n")
            shown = printable(json.dumps(reply.to_json(), ensure_ascii=False))
            out.write(f"    reply:    {shown}\n")
            out.flush()
    return 0


def main() -> int:
    for stream in (sys.stdin, sys.stdout):
        stream.reconfigure(encoding="utf-8")
    return run(sys.stdin.read().split("\n"), sys.stdout)


if __name__ == "__main__":
    sys.exit(main())
