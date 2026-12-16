# The Angler's Guardrail

Action-Specific Evidence Contracts (ASEC): an untrusted LLM agent may only *propose* tool calls.
A trusted pipeline checks, deterministically, whether trusted evidence justifies the exact
operation, on the exact target, with the exact values, before a separate trusted controller
performs any write.

Perceptron Hackathon (IIT Bombay × Optiver), Problem 9, Theme 6.

- Specification: [`docs/abstract.pdf`](docs/abstract.pdf)
- Implementation plan and all design decisions: [`docs/plan.md`](docs/plan.md)
- Security model (what is and is not guaranteed): [`docs/security-model.md`](docs/security-model.md)

## Quick start (PowerShell)

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/). The guided demo is self-contained and needs no Ollama or external API keys.

```powershell
uv sync --extra demo
uv run --extra demo angler-demo --reset
uv run --extra demo angler-demo --check
uv run --extra demo angler-demo
```

## Development

```powershell
uv sync
uv run pytest
uv run ruff check .
```
