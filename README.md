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

## Operations console

```powershell
uv run angler-console    # http://127.0.0.1:8600, Ctrl+C to stop
```

It starts with a fresh sandbox each time (`--keep` keeps the last one). **Inbox** gives a plain-English request to a local model (Ollama, `llama3.1:8b`), which writes the
proposal itself; each also has a scripted backup. A request has to name its record (such as `ORD-1001`); one that names none, or a proposal
citing an id the model made up, is not submitted. **Attack lab** takes a request in plain English or as raw JSON and sends it through the real pipeline, **Audit
log** replays stored decisions, **Records** compares the databases with and without the
guardrail, and **Policies** lists each operation's checks. All effects are simulated. The
guided Streamlit demo above is still available.

## Development

```powershell
uv sync
uv run pytest
uv run ruff check .
```
