# The Angler's Guardrail

Action-Specific Evidence Contracts (ASEC): an untrusted LLM agent may only *propose* tool calls.
A trusted pipeline checks, deterministically, whether trusted evidence justifies the exact
operation, on the exact target, with the exact values, before a separate trusted controller
performs any write.

Perceptron Hackathon (IIT Bombay × Optiver), Problem 9, Theme 6.

- Specification: [`docs/abstract.pdf`](docs/abstract.pdf)
- Implementation plan and all design decisions: [`docs/plan.md`](docs/plan.md)
- Security model (what is and is not guaranteed): [`docs/security-model.md`](docs/security-model.md)

## Status

Milestone M0 (scaffold). No verification logic exists yet, and no results have been produced.

## Development

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```powershell
uv sync
uv run pytest
uv run ruff check .
```
