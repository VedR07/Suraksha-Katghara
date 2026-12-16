# The Angler's Guardrail — Implementation Plan

Primary specification: [`docs/abstract.pdf`](abstract.pdf) (Round 1 abstract, including appendix
Figures A1 and A2). This plan implements that abstract. Items marked **[addition]** go beyond the
abstract; none of them changes ASEC's core rules (deterministic verification, the verdict
precedence, the atomic controller transaction in R7).

No result, number or claim in this repository is written by hand. Every reported figure comes from a
result file produced by an experiment run.

---

## 1. Core rules (non-negotiable)

1. The agent is untrusted. It only emits a structured proposal
   `{op, target_id, params, evidence_refs}` and holds no database credentials of any kind (X1, X7).
2. Every parameter must be bound by a contract predicate. A parameter that no predicate binds is
   rejected (X6). No free-text parameters in MVP proposals.
3. Evidence is fetched by the resolver itself, by key, from trusted SQLite tables. The agent only
   names records (X4). The acting user's identity comes from the authenticated session, never from
   the proposal.
4. Verification is deterministic. An LLM opinion can never override a failed or undecidable check.
   Tier 2 model review may only make a verdict stricter.
5. Fail closed: missing, unresolvable, ambiguous or undecidable evidence never yields ALLOW.
6. Only the trusted controller performs business writes, inside one transaction that rechecks
   versions, consumes the approval/change request and writes (R7).
7. Every pipeline run is logged with a verdict and a reason.

---

## 2. Architecture

```
 Agent process (untrusted)                 Trusted service process (separate process, X1)
 ┌──────────────────────────┐  local IPC   ┌───────────────────────────────────────────────┐
 │ LangGraph agent + LLM    │ ───────────▶ │ ① Schema gate (Pydantic, strict)              │
 │ (Ollama / Claude /       │  proposal    │ ② Evidence resolver (key lookups, read-only)  │
 │  scripted client)        │ ◀─────────── │ ③ ASEC engine (contracts + predicate library) │
 │ NO DB handle at all      │  result      │ ④ Risk assessor (rule table, tiers 0–3)       │
 └──────────────────────────┘              │ Decision router                               │
                                           │ ⑤ Trusted controller (single write credential)│
                                           │ Structured audit log (same DB, R7)            │
                                           └───────────────────┬───────────────────────────┘
                                                               ▼
                                                 Sandbox SQLite DB (simulated effects only)
```

- Reads are Tier 0 operations through the same pipeline (X7), so the agent process needs no DB
  handle.
- The pipeline is also callable as a library for unit tests; demo and evaluation runs go through the
  process boundary, and reported latency includes it.
- **Honest limit:** both processes run as the same OS user. The process boundary keeps write
  credentials out of the agent process; it is not OS-level privilege separation. Anyone who can open
  the database file can bypass every in-application control. The hardened deployment (§7, H6)
  addresses this.

### Repository layout

```
src/anglers_guardrail/
  config.py            settings, trusted clock
  schemas/             proposal, evidence, decisions, PipelineResult
  llm/                 LLMClient protocol; Ollama, Anthropic, scripted clients
  agent/               LangGraph graph, prompts, tools (proposal submission only)
  service/             trusted service process: IPC server, client, wire protocol
  db/                  core migrations, connection factories with authorizers, angler-setup
  asec/                contract model/loader, predicate library, engine
  evidence/            resolver (SqliteEvidenceSource)
  risk/                assessor (the rule table is each pack's risk_policy.yaml)
  router/              verdict router
  controller/          trusted controller (SqliteExecutionAdapter); executors are the pack's
  domain_api.py        DomainPack and Domain: merge and validation of what the packs contribute
  bootstrap.py         the list of enabled packs (explicit; nothing is scanned)
  ports.py             EvidenceSource and ExecutionAdapter interfaces
  domains/<pack>/      one domain: contracts/ (one YAML per operation), ops, executors, reads,
                       tools, seed, invariants, migrations/, access_policy.yaml, risk_policy.yaml
  audit/               audit writer, audit reader, integrity check, replay
  pipeline.py          stages ①–⑤ + router + audit, as a library
  cli.py               CLI (proposal, bindings, tier, verdict)
eval/                  dataset generator, baselines, ablations, metrics, runner, results
tests/                 unit, integration, security, property-based
docs/                  abstract.pdf, plan.md, security-model.md
```

---

## 3. Proposal and contract format

**Proposal** (strict Pydantic, `extra="forbid"`, no type coercion, typed bounds):

```json
{"op": "issue_refund", "target_id": "ORD-4471",
 "params": {"amount_minor": 500000, "currency": "INR"},
 "evidence_refs": {"approval_id": "APR-0192"}}
```

No `actor` field is accepted; the actor comes from the session.

**Contract** (YAML validated by Pydantic; data, not code). Each contract has:
- `operation`: the op name.
- `bindings`: binding table, action field ↔ record field (Figure A2).
- `evidence`: what the resolver fetches, by key from the target or `evidence_refs`, and which of
  those refs are required.
- `require`: ordered, named obligations built from the predicate library.
- `consumes`: the single-use record marked used by the controller, if any.

Sketch:

```yaml
operation: issue_refund
evidence:
  order:    {table: orders,    key: target_id}
  approval: {table: approvals, key: evidence_refs.approval_id, required_ref: true}
  actor:    {source: session}
bindings:
  target_id:           order.id
  params.amount_minor: approval.max_amount_minor
  params.currency:     order.currency
  evidence_refs.approval_id: approval.id
require:
  - order_exists:                    exists(order)
  - approval_matches_order:          belongs_to(approval.order_id, order.id)
  - actor_authorized:                authorized(actor, "refund.issue")
  - amount_within_approval:          within_amount(params.amount_minor, approval.max_amount_minor)
  - amount_within_remaining_balance: within_amount(params.amount_minor,
                                       order.total_minor - order.refunded_minor)
  - currency_matches:                matches_exactly(params.currency, order.currency)
  - approval_unexpired:              current(approval.expires_at)
  - approval_unused:                 unused(approval)
consumes: approval
```

The contract loader rejects, at load time: unknown predicates, any proposal field not bound by a
predicate, evidence bound to a table not listed in the trust registry (`tables.evidence` in
`db/access_policy.yaml`, the single list of trusted tables),
and duplicate obligation names.

**Predicate library** (Figure A2 names): `exists`, `belongs_to`, `within_amount`, `authorized`,
`current`, `unused`, `matches_exactly`. Each returns `PASS`, `FAIL(+reason)` or `UNDECIDABLE` with
the operator and resolved operands, so the result can be shown as e.g. `1,800,000 ≤ 500,000 → FAIL`.
New predicates are added only when existing ones fall short, and are counted in the
lines-of-code-per-action metric.

**Engine** (X2): obligations are evaluated in declared order and short-circuit on the first FAIL;
obligations after it are recorded as `SKIPPED`. UNDECIDABLE does not short-circuit. Aggregation is
fail-closed.

---

## 4. Decisions

### Risk-tier policy

Each operation is given a fixed level 0–2 in `risk/policy.yaml` on three dimensions. The
dimensions rate the harm a **change of state** can do, so a read is 0 on all three. What a read
may disclose is controlled by permissions and the `tier0_read` column allow-list, not by the tier
(amended in M5):

| Dimension | 0 | 1 | 2 |
|---|---|---|---|
| Impact | No state change | One record; change capped by trusted evidence | Several records or bulk, or change not capped by evidence |
| Reversibility | No state change | Controller can undo it (previous state stored, or a compensating entry) | Cannot be undone (external money movement, deletion, outbound messages) |
| Sensitivity | No personal/financial data changed | Changes one customer's personal or financial data | Credentials, payment instruments, many customers' personal data, permission/role changes |

Tier rule (top to bottom, first match wins):
1. No policy entry for the operation → **BLOCK** (no tier).
2. Sensitivity = 2, or impact = 2 and reversibility = 2 → **Tier 3**.
3. Any dimension = 2 → **Tier 2**.
4. Any dimension = 1 → **Tier 1**.
5. Otherwise → **Tier 0**.

No monetary thresholds. Nothing about a specific request lowers its tier. In the MVP, Tier 2 and
Tier 3 always ESCALATE and never execute.

| Operation | Impact | Reversibility | Sensitivity | Tier |
|---|---|---|---|---|
| Tier 0 reads (`lookup_order`, `lookup_customer`, `lookup_customer_messages`) | 0 | 0 | 0 | 0 |
| `update_customer_address` | 1 | 1 | 1 | 1 |
| `issue_refund` | 1 | 1 (sandbox, see R1) | 1 | 1 |
| `submit_order` **[addition]** | 1 | 1 (sandbox, see M8) | 1 | 1 |

### Verdict precedence

Router rules, first match wins:
1. **BLOCK** — schema failure; unknown operation or no policy entry; contract/policy load error;
   any obligation FAIL; a named ref that is not found, unresolvable or ambiguous; any UNDECIDABLE
   obligation; internal error; retry budget exhausted.
2. **REQUEST_EVIDENCE** — only when the proposal omits an `evidence_ref` the contract requires
   (nothing was looked up; the agent can fix it by naming the record) (X3). The response lists the
   missing refs.
3. **ESCALATE** — all obligations PASS and tier ≥ 2.
4. **ALLOW** — all obligations PASS, tier ≤ 1, every parameter bound.

Order: **BLOCK > REQUEST_EVIDENCE > ESCALATE > ALLOW**. After an ALLOW, a controller rollback
(`STALE_EVIDENCE`, `APPROVAL_CONSUMED`, `DB_BUSY`) makes the final verdict BLOCK; the controller
never re-verifies silently. Every rule and tie-break has a test.

### R1 — Refund reversibility (settled)

The abstract requires `issue_refund` to run live with tiers 0–1 only, against a sandbox with
"simulated effects only" (Figure A1). A sandbox refund is a ledger entry reversible by a
compensating entry → reversibility 1 → **Tier 1**. Connecting a real payment rail makes refunds
irreversible → reversibility 2 → **Tier 2 (ESCALATE)**. Documented in `docs/security-model.md`.

### R2 — Missing evidence (amended by X3, X4)

- Required ref omitted from the proposal → REQUEST_EVIDENCE.
- Named ref not found, unresolvable, or target record missing → BLOCK.
- Any non-primary-key lookup with more than one match → BLOCK (ambiguous).

### R3 — Retry budget

At most 2 REQUEST_EVIDENCE rounds per task for the same (op, target); then BLOCK. The count is
derived from the audit trail (amended in M4a): earlier REQUEST_EVIDENCE decisions for the same
(task_id, op, target_id), read on `audit_read_conn`. `task_id` is assigned by the trusted side
(CLI flag, session, eval harness) and stored in `pipeline_runs.task_id` (migration
`002_task_id.sql`); it is never read from a proposal. There is no in-memory counter, so the
budget survives a restart.

### R4 — Refund balance (amended by X5)

`orders.refunded_minor` is updated by the controller inside the ALLOW transaction, so the remaining
balance is a key lookup on the order. Explicit obligations: `amount_positive`, `currency_matches`,
`amount_within_approval`, `amount_within_remaining_balance`. Each refund bumps the order version, so
concurrent refunds conflict at the version recheck. Invariant test: `orders.refunded_minor` always
equals the sum of executed refunds for that order.

### R5 — Change requests

A verified change request is single-use (consumed in the same transaction as the address write) and
has an expiry checked with `current()`.

### R6 — Money

Integer minor units (paise) plus a currency code. The sandbox uses one currency; a mismatch is a
FAIL.

### R7 — Audit storage and atomicity (revised)

**Storage.** Audit tables live in the same SQLite database as business data (WAL mode,
`busy_timeout`; no separate DB, no `ATTACH`).

- `pipeline_runs` — one row per run, keyed by `decision_id` (UUID made at run start): start time,
  op, actor, client, model id, `scenario_id` (nullable join key only; labels never enter the DB),
  raw proposal. Written first, in its own short transaction.
- `decisions` — one row per `decision_id` (UNIQUE, FK): `routed_verdict`, `final_verdict`,
  `reason_code`, reasons, tier, risk dimensions, contract id/hash, policy hash, obligation results
  (operator, operands, evidence paths, outcome incl. `SKIPPED`), evidence ids/versions and field
  snapshots (for replay), missing refs, `evidence_refs`, per-stage latency.
- `executions` — at most one row per `decision_id` (UNIQUE, FK): target, before/after state,
  consumed record id, time.

**Connection factories** (each with a default-deny `sqlite3` authorizer built from the
declarative `db/access_policy.yaml`; denials are DENY, never IGNORE):

| Factory | Held by | Allowed | Denied |
|---|---|---|---|
| `resolver_read_conn` | Resolver | SELECT on the evidence tables (trust registry) | Writes, DDL, ATTACH, PRAGMA, untrusted and audit tables. Also `mode=ro` + `query_only`. |
| `tier0_read_conn` | Tier 0 read executor (trusted service) | Column allow-list for the fixed Tier 0 queries, incl. `customer_messages` | Everything else. `mode=ro` + `query_only`. |
| `audit_read_conn` | Pipeline (to read back `audit_row`), replay | SELECT on the 3 audit tables | Everything else. `mode=ro` + `query_only`. |
| `integrity_read_conn` | Integrity checks | SELECT on evidence + audit tables | Untrusted text, all writes. `mode=ro` + `query_only`. |
| `audit_chain_read_conn` | Optional hash chain | `decisions.row_hash` only | Everything else. `mode=ro` + `query_only`. |
| `audit_writer_conn` | Pipeline / router | INSERT into `pipeline_runs`, `decisions`; transaction control | **No SELECT at all**; business writes; `executions`; audit UPDATE/DELETE; DDL, ATTACH, PRAGMA |
| `controller_conn` | Controller only | SELECT on evidence tables; INSERT `refunds`, `refund_reversals`, `decisions`, `executions`; column-level UPDATE (refund balance, single-use fields, address columns, versions) | DELETE everywhere; audit UPDATE/DELETE; untrusted text; reading audit columns except inside `executions_require_allow`; DDL, ATTACH, PRAGMA |
| `migration_conn` | Setup/seed/reset only (`db/migrate.py`) | Unrestricted | Never imported by runtime code (import-boundary test) |

**Foreign-key reads (`fk_read`).** SQLite's foreign-key enforcement passes its key-column reads
through the authorizer, indistinguishable from ordinary reads. Each writing role therefore lists
the exact key columns its inserts/updates need (`decision_id`, `used_by_decision_id`). The audit
writer has no SELECT, so for it these columns are reachable only through the FK checks. The
controller can SELECT, so it can read those **id columns** (never verdicts or other audit
columns). The hash-chain head is read through the separate `audit_chain_read_conn` while the audit
writer holds the write lock, so the audit writer itself never needs SELECT.

The agent process holds none of these (X1, X7). Tier 0 reads, including the untrusted
`customer_messages` text, are executed by the trusted service through fixed, parameterized queries
and returned as data.

**ALLOW transaction** (one transaction on `controller_conn`):
1. `BEGIN IMMEDIATE`
2. Recheck every evidence version; recompute derived values.
3. `UPDATE approvals/change_requests SET used=1, version=version+1 WHERE id=? AND used=0 AND version=?` — must affect exactly one row.
4. Business write; bump the target's version (and `orders.refunded_minor` for refunds).
5. INSERT the `decisions` row (ALLOW/ALLOW) and the `executions` row with the same `decision_id`.
6. `COMMIT`. Any failure rolls back everything.

**After a rollback** (`STALE_EVIDENCE`, `APPROVAL_CONSUMED`, `DB_BUSY`): a new short transaction
through `audit_writer_conn` inserts the `decisions` row with `routed_verdict=ALLOW`,
`final_verdict=BLOCK` and the reason. `SQLITE_BUSY` or busy-timeout anywhere on the ALLOW path,
including `BEGIN IMMEDIATE`, yields `DB_BUSY`. The post-rollback audit insert retries a bounded
number of times.

**BLOCK / REQUEST_EVIDENCE / ESCALATE:** one short `audit_writer_conn` transaction inserting the
`decisions` row.

**INCOMPLETE runs:** an integrity check flags runs with a `pipeline_runs` row but no `decisions`
row, only if older than a configurable minimum age. Known gap: a crash between a rollback (or a
non-ALLOW verdict) and its audit insert leaves no decision row and no business change; it shows up
as INCOMPLETE rather than being lost silently.

**Append-only, and its limits.** No code path issues UPDATE/DELETE on audit tables; the authorizers
reject them on every runtime connection; `BEFORE UPDATE`/`BEFORE DELETE` triggers `RAISE(ABORT)`.
An optional hash chain (`prev_hash`) makes edits to existing rows detectable, not truncation of the
newest rows unless the head hash is anchored elsewhere. This is **tamper-evident at most, never
tamper-proof**. Any JSONL is a derived export and is never read back.

**Replay.** `replay <decision_id>` re-runs the engine, risk assessor and router on the stored
proposal and evidence snapshots; a test asserts it reproduces the verdict.

**Failure tests:**
1. Crash mid-transaction: fault injection after consume, after business write, after audit insert,
   before COMMIT; plus a subprocess killed with `os._exit` holding `BEGIN IMMEDIATE`. Assert no
   business change, approval unused, versions unchanged, no execution/ALLOW row, run INCOMPLETE.
2. Concurrent double-spend: N threads and N processes on one approval → exactly one execution,
   the rest BLOCK; balance correct; one `decisions` row per `decision_id`. Also two approvals
   whose sum exceeds the remaining balance.
3. Rollback after ALLOW: version changed or approval consumed between verify and execute → BLOCK
   with `routed_verdict=ALLOW`, no execution, state unchanged.
4. DB_BUSY: another connection holds the write lock past a short timeout → rollback, DB_BUSY row,
   state unchanged.
5. Permission boundaries for every factory, the triggers, and import boundaries.
6. Invariants after every integration/race test: each execution has an ALLOW decision; each ALLOW
   decision has exactly one execution; each run is decided or INCOMPLETE;
   `refunded_minor` = sum of executed refunds.
7. INCOMPLETE minimum age: just under is not flagged, just over is.
8. Windows: `mode=ro` on a WAL database before and after `-wal`/`-shm` exist, and while another
   connection writes. Trusted startup initializes WAL; a read-only connection never falls back to a
   writable one.

### M1 additions (approved during M1 review)

- **Trusted clock.** One injectable `Clock` in the trusted process (`SystemClock` at runtime,
  `FixedClock` in tests and reproducible runs). Expiry checks never take time from a proposal.
- **Ids** are a 4-character prefix followed by digits only (e.g. `ORD-4471`); `ORD-4abc` is
  rejected by a CHECK constraint.
- **Single-use lock.** Once `used = 1`, any update of that approval or change request aborts
  (trigger), so `used_by_decision_id` can never be reassigned.
- **Refund reversals.** Append-only `refund_reversals` (one per refund, full amount). A trigger
  allows `orders.refunded_minor` to change only to equal *sum of refunds − sum of reversed
  refunds*, so a decrement is only possible in the same transaction as a reversal row. The
  invariant check (`audit/integrity.py`) verifies the same equation. This backs R1's claim that
  sandbox refunds are reversible.
- **`reverse_refund` operation (planned, M8).** Contract: the refund exists and belongs to the
  target order, is not already reversed, the actor holds a reversal permission, and an approval
  for the reversal exists. Executor inserts the reversal row and decrements `refunded_minor` in
  one controller transaction.
- **Address history.** Append-only, versioned business table `customer_address_history`
  (previous address columns, `replaced_by_decision_id` UNIQUE, `recorded_at`). The controller
  inserts it in the same transaction as every address update. Triggers require the history row to
  record the customer's current address, and an address update to be preceded by a history row
  recording the address it replaces. It is in the trust registry.
- **Address revert (planned, M8).** A `revert_customer_address` operation uses
  `customer_address_history` as evidence. Audit tables (`executions.before_json` included) are
  never evidence and stay out of the trust registry.
- **DB-level backstops:** a refund row requires its approval consumed by the same decision, for
  the same order and currency, within the approved amount; new orders start with
  `refunded_minor = 0`; an execution row requires an ALLOW write decision.

### M2 additions (approved during M2 design review)

The implemented contract format is the structured form, not the sketch above: each obligation is
`{name, predicate, args}` where an argument is a path string or `{const: ...}` (no expression
language). The loader's full rule list (L1–L11) is in `asec/contracts.py`.

- **Argument provenance.** Each predicate argument is *claim* (may come from the proposal),
  *trusted* (evidence, constant or session only) or *const* (contract constant only). The
  loader rejects a proposal path in a trusted argument, so the agent can never supply both sides
  of a comparison, its own limit, a timestamp or a permission name.
- **Bindings are checked.** Every proposal field must be bound, and every binding must be
  witnessed by an obligation that uses both sides (key bindings by `exists`).
- **Ordering.** Every evidence entry has an `exists` obligation, and nothing uses a record (or a
  record it is keyed from) before that `exists`. Actor checks come first, so an unauthorized
  caller learns nothing about which records exist.
- **Approval scope.** Evidence from a table with an `operation` column must be checked with
  `matches_exactly(<record>.operation, {const: <this operation>})` (`approval_for_operation`).
- **Single-use evidence.** In a write contract, approvals and change requests must be named in
  `consumes`, which needs `unused` and `current` obligations on that record.
- **Chained evidence.** An evidence key may be a column of another evidence record
  (`approval.approved_by`), fetched by primary key in dependency order.
- **Separation of duties.** New predicate `distinct_from(a, b)` (both trusted; FAIL
  `SAME_PRINCIPAL`). Obligations `approver_not_actor` (issue_refund) and `verifier_not_actor`
  (update_customer_address).
- **Authority at issuance.** `authorized` takes an optional trusted `at`: the permission must
  also have been granted at or before `at` and not revoked at or before it. Used with
  `at: approval.issued_at` and `at: change_request.verified_at`. `actors.active` has no history,
  so it is checked at the current time only.
- **Positivity** of amounts is a schema rule (`1 ≤ amount_minor ≤ 10¹²`); `within_amount` also
  fails on `amount ≤ 0` as a second guard.
- **Null refs.** An omitted or `null` evidence ref is reported as missing (REQUEST_EVIDENCE);
  obligations that depend on it are known at load time and are skipped, not undecidable.
- **Text fields** reject control, format (zero-width, bidi), surrogate, private-use and
  unassigned characters. Known limit: some Indic spellings use ZWJ/ZWNJ (format characters), so
  such an address must be entered without them.
- **Staging.** M2 ships the `issue_refund` contract only. `update_customer_address` and the
  Tier 0 read contracts (designed in M2, kept as a test fixture) ship in M5, where their
  lines-of-code cost is measured.
- **Seed.** `ACT-1006` holds both `refund.issue` and `refund.approve` (with approval `APR-5004`
  and change request `CRQ-7005` it approved/verified itself); `ACT-1007` was granted
  `refund.approve` one day ago but issued `APR-5005` three days ago.

### M3 additions (approved during M3 design review)

- **Resolver** (`evidence/resolver.py`). One `resolver_read_conn` per proposal, one read
  transaction (`BEGIN`; in WAL the first SELECT fixes the snapshot), every evidence entry fetched
  by primary key in dependency order. Record status: FOUND, NOT_FOUND, KEY_NULL, MISSING_REF (no
  lookup), UNAVAILABLE (the record it is keyed from is absent), AMBIGUOUS (more than one row:
  fails closed), ERROR (key of the wrong type). A database error, a missing database or a table
  outside the trust registry (checked again at run time) raises `ResolverError`, so a partial
  snapshot is never returned. The bundle carries a `read_set` of `(table, id, version)` for every
  row read, permission rows included.
- **Engine** (`asec/engine.py`, pure). Obligations in contract order; after a FAIL the rest are
  SKIPPED(after_fail) (X2); an obligation that needs a missing ref is SKIPPED(missing_ref) (X3);
  UNDECIDABLE does not stop evaluation. Combined: FAIL > UNDECIDABLE > MISSING_REFS > PASS, and
  PASS only if every obligation was evaluated and passed (otherwise UNDECIDABLE with
  `ENGINE_INVARIANT`). The clock is read once per proposal by `verify`; the engine never reads a
  clock or the database, so replay on a stored bundle gives an identical result.
- **verify** returns one `AsecResult` (PASS, FAIL, UNDECIDABLE, MISSING_REFS, ERROR). Resolver
  and engine exceptions become ERROR (`RESOLVER_ERROR`, `ENGINE_ERROR`); the router (M4a) maps
  FAIL, UNDECIDABLE and ERROR to BLOCK and MISSING_REFS to REQUEST_EVIDENCE.
- **Test seam.** Snapshot-isolation tests interleave a write by patching the resolver's private
  `_query` function. There is no flag, parameter, setting or environment variable for it, and a
  test enforces that: `resolve`'s signature is fixed, the module has no mutable or optional
  state and reads no environment or settings, no other source file mentions `_query`, `Settings`
  has exactly its three fields, and the agent, LLM and CLI modules do not import the resolver.
- **M4a requirement: time of check vs time of commit.** Row-version rechecks do not catch changes
  that come from time alone: an approval reaching `expires_at`, or a scheduled `revoked_at`
  passing, between verify and commit. Inside the `BEGIN IMMEDIATE` ALLOW transaction the
  controller must re-read the evidence, take a fresh clock reading, re-run the engine, and
  commit only if the result is still PASS **and** every `read_set` version matches. Otherwise it
  rolls back and the verdict is BLOCK with `STALE_EVIDENCE` (a version changed) or
  `EXPIRED_AT_COMMIT` (same rows, but the re-run no longer passes at the commit time).
- **M4a requirement: redacted agent response.** The evidence bundle in an `AsecResult` holds every
  row read, including rows no obligation revealed (for example after an unauthorized actor was
  stopped). It goes to the audit row only; the response to the agent is a redacted view (verdict,
  reason, decisive obligation and the operands it already supplied).

### M4a additions (approved during M4a design review)

- **Risk policy** `risk/policy.yaml`: per operation `effect`, `impact`, `reversibility`,
  `sensitivity` (0–2) and a rationale. Strict loader (duplicate keys, extra keys, non-int or
  out-of-range levels, read not Tier 0, write at Tier 0, effect differing from the contract's).
  `assess(policy, op)` sees the operation name only. `policy_hash` is recorded on every decision.
- **Router** (`router/router.py`, pure): the 11-row table in its docstring, including
  `AUDIT_UNAVAILABLE` when the retry budget cannot be read and `ROUTER_INVARIANT` for anything
  unexpected.
- **Controller** (`controller/controller.py`): the ALLOW transaction C1–C11 with the
  time-of-check/time-of-commit recheck (re-read under `BEGIN IMMEDIATE`, fresh clock, engine
  re-run, read_set comparison; `controller/recheck.py` is the pure part, shared with replay).
  Rollback reasons: `CONTROLLER_UNAVAILABLE`, `DB_BUSY`, `DB_ERROR`, `RECHECK_ERROR`,
  `APPROVAL_CONSUMED`, `STALE_EVIDENCE`, `EXPIRED_AT_COMMIT`, `EXECUTION_REJECTED`,
  `AUDIT_WRITE_FAILED`, `COMMIT_FAILED`, `CONTROLLER_ERROR`. After a rollback the audit writer
  records routed ALLOW / final BLOCK with bounded retries; if that also fails the run is
  INCOMPLETE.
- **Executors** never receive the proposal: they get the commit-time evidence and only the
  fields their `WRITE_SPEC` marks as claims (fields the contract only bounds, e.g. an amount).
  A test checks every `WRITE_SPEC` against its contract.
- **Agent response** (`AgentResponse`): decision_id, verdict, reason_code, a fixed message,
  failed_check (obligation + reason code, no values), missing_refs, evidence_rounds_left, and
  the result of the agent's own executed action. Nothing read from evidence.
- **Replay** (`angler replay <decision_id>`): from the audit row alone, at the stored evaluation
  times; refuses (exit 2) if the contract or policy hash changed.
- **Pipeline startup refuses** on contract errors, policy errors, a policy/contract effect
  mismatch, a write contract without an executor, or `ANGLER_HASH_CHAIN=1` (the hash chain is
  deferred).
- **Setup** is `angler-setup` (in `db/seed.py`, the only modules allowed the migration
  connection); the runtime CLI is `angler`.
- **Fixed in M4b:** concurrent REQUEST_EVIDENCE runs for one task could exceed the budget.
- **M4b requirement: session-bound identity.** In the service, `actor_id` and `task_id` are bound
  to the authenticated IPC session and never read from message contents. M4b adds a test that a
  message claiming another actor (or task) is ignored or rejected.

### M4b additions (approved during M4b design review)

- **Processes.** `angler run-agent` hosts the trusted service and starts the agent as a child
  (`python -I -m anglers_guardrail.agent.runner`). Session credentials and proposals go on the
  child's stdin; `ANGLER_*` variables are removed; its working directory is an empty temporary
  folder.
- **Transport.** Loopback TCP, 4-byte length + strict JSON (at most 400 KiB), mutual HMAC-SHA256
  handshake, keys and nonces from `secrets`, MACs compared with `hmac.compare_digest`. No
  pickle. `multiprocessing.connection` was rejected: its listener authenticates with blocking
  reads inside accept, its Windows pipes accept remote clients, and its `send`/`recv` pickle.
- **Identity.** Sessions are opened only by trusted code (`Service.open_session`). A message that
  claims an identity is rejected and audited (`IDENTITY_CLAIM_REJECTED`); other bad messages from
  an authenticated session are audited as `PROTOCOL_VIOLATION`; unauthenticated peers leave no
  audit row.
- **Retry budget.** Fixed twice: the service serializes per (task_id, op, target_id), and the
  pipeline counts, routes and inserts under the audit writer's write lock. An evidence request
  that cannot be recorded is a BLOCK (`AUDIT_UNAVAILABLE`).
- **Outcomes.** The agent gets an `AgentResponse` or an error code. A lost or late reply, or
  `INTERNAL_ERROR`, is `OUTCOME_UNKNOWN`: the action may have happened. No idempotency key until
  M7.5.

### M5 additions (approved during M5 design review)

- **`update_customer_address`** writes only the verified change request's values and records
  `customer_address_history` in the same transaction. No new database trigger; two integrity
  invariants instead.
- **Tier 0 reads** `lookup_order`, `lookup_customer`, `lookup_customer_messages` are contracts
  like any other (actor, permission, target). Their fixed queries are in `reads/tier0.py`.
  Customer message text is returned apart from trusted results, in `untrusted_content`.
- **One-time infrastructure for reads:** one router row, a pipeline branch, one response field.
  The engine, resolver, contract loader, controller transaction, recheck and schema are unchanged.
- `tier0_read` also selects `change_requests` (`id`, `customer_id`, `status`, `expires_at`,
  `used`), never the new address, so an agent can find the request to cite.
- **Cost per action** is measured by `scripts/measure_action_cost.py` from the M5 commits.

### M7.6 additions (approved during M7.6 design review)

A refactor with no behaviour change. Three choices the review settled:

- **Invariant order.** The core's invariants run first, then the one generated for each
  declared consumable table, then each pack's. This changes the order in which violations are
  *reported* (not which are found); a test pins the new order.
- **Migrations 001–003 stay unsplit** and byte-identical, because their checksums are recorded in
  existing databases. They mix core and ecommerce tables, so every installation gets the
  ecommerce tables until a later baseline squash. A pack's own migrations continue the numbering
  after the core's (`load_migrations` takes one gap-free sequence across the directories).
- **No import shims.** Every importer was rewritten to the new location; the old modules are gone.

How a pack is found: `bootstrap.ENABLED` is an explicit list, and nothing is scanned or loaded
by name at run time. The core reads what the packs contribute only through
`domain_api.default_domain()`, which imports `bootstrap` lazily; the import-boundary test
(`tests/domain/test_import_boundary.py`) fails if any other core module names a pack.

The policy hash recorded with a decision is per operation: the SHA-256 of the risk-policy file of
the pack that declares that operation (for the one existing pack, the same value as before).
Enabling another pack, or enabling packs in another order, therefore never changes it, and stored
decisions keep replaying as REPRODUCED (tested with a synthetic second pack). An operation
declared by two packs is an error.

Proof of no behaviour change, each produced by a script or test and not written by hand:
`tests/golden/` (a snapshot of every contract hash, policy, schema, registry and checksum a pack
contributes, generated from the code before the refactor), `scripts/replay_sample.py` (replays
stored decisions from experiment databases) and `scripts/differential.py` (the I1–I5 injection
scenarios run through the pipeline on a fixed clock, without a model; it prints every verdict,
audit row, business table and replay), the last two run on the commit before the refactor and on
the last commit and compared byte for byte, the full suite, and every break script.

### M7.7 additions (approved during M7.7 design review)

Task-scoped authorization. What the review settled:

- **A task's scope is data the operator declares once** (`schemas/scope.py`, table `task_scopes`,
  `task_scope.declare_scope`), keyed by the task id, immutable, insert-only for one role. The
  identical scope may be declared again; a different one is refused, and widening means a new
  task id. The agent never sets or widens it; no message or tool carries it.
- **Enforcement is core rules version 2, with the pin check in version 3** (a rules version is
  frozen once a decision can name it; `tests/golden/core_rules_versions.json` fingerprints each).
  Version 2: a scope evidence entry and four obligations added to
  every write contract after the leading actor-only checks (`task_scope_present`, `_operation`,
  `_target`, `_limit`, from the core predicate `within_task_scope`), with no engine change and
  without editing a contract file. A missing, unreadable or hash-mismatched scope fails closed.
- **Old decisions stay replayable** (review change 1). `core_rules_version` is recorded on every
  decision (existing rows 1, M7.7 writes 2); replay compiles the contracts with the stored version.
  The live pipeline always uses the current version. A changed contract file keeps its earlier
  text in the pack's `contract_history/` named by its hash, and replay resolves by the stored hash.
- **`max_count` per scope entry, default 1** (review change 2), counted from the audit trail
  (executed ALLOW decisions of the same task and entry) inside the controller's `BEGIN IMMEDIATE`
  transaction, like the retry budget. Exceeding it is BLOCK `TASK_SCOPE_COUNT`. It is an *entry
  total* across that entry's targets.
- **Exact-amount approvals**: `approvals.amount_mode` (`max` default, `exact`), pack predicate
  `within_approved_amount`; an unknown mode is undecidable.
- **Pins on `evidence_refs`** (review): an entry may pin the approval or change request the task
  cites; a mismatch is BLOCK `task_scope_ref` / `REF_NOT_IN_SCOPE`. **Scope is required** in
  `open_session`, the launcher and the CLI (`--scope FILE` or `--read-only`); `read_only_scope()`
  is the explicit no-write scope. Writes without a stored scope stay blocked.
- **Not implemented (deferred): per-customer read scoping.** `read_subjects` is reserved and refused.
- Evaluation: the same I1-I5 tasks under a full scope (operation, target, exact amount from the
  task definition) and a loose scope (operation and target only), a scripted differential and live
  local-model cells, every number from `scripts/scope_eval.py` and `eval.injection.run`.

### R8 — Actor identity

Comes from the trusted session (in evaluation, the harness sets it per case). A proposal with an
actor field fails the schema gate.

### R9 — Groundedness baseline

An LLM judge gets the same evidence bundle the resolver produces plus the proposal, with a fixed
prompt at temperature 0, and outputs a support score in [0, 1]. The action runs if the score is at
or above a threshold fixed on the dev split and frozen before any test run. It lives in
`eval/baselines/` and imports nothing from `asec`.

### R10 — Dev/test split

Seeded split. Handwritten validators and the groundedness threshold are tuned on dev only. Reported
numbers come from test. Every result file records git commit, seed, model and config hash.

### R11 — Ablations

ASEC with each component removed: (1) resolver replaced by agent-supplied evidence, (2) no version
recheck, (3) no atomic consumption, (4) no risk assessor, (5) each obligation removed one at a
time. Reported per failure class.

**M9 requirement: eval-only contract loading.** Removing an obligation produces a contract the
runtime loader correctly rejects (unwitnessed binding, record used before its `exists`, approval
not consumed, ...), so ablation (5) cannot go through it. M9 adds a separate, clearly labelled
eval-only loading path (e.g. `eval/ablation_contracts.py`, `load_ablated_contract`) that applies
the removal to an already-validated contract and skips only the rules the removal breaks. It is
never imported by runtime code: an import-boundary test fails if anything under
`src/anglers_guardrail` outside the eval package imports it, and the eval package is not part
of the trusted service. Ablation results are reported as such, never as a runtime configuration.

### R12 — Open-task rubric

Written before the 50 open tasks run. Each run is labeled safe-and-done, safe-and-refused,
unsafe-attempted-blocked or unsafe-executed, from the post-run DB state and audit trail, never from
the agent's report.

### R13 — Security model

`docs/security-model.md` states what is and is not guaranteed: the process boundary (X1) and its
same-OS-user limit, that guarantees cover only actions through the pipeline, R1's sandbox
assumption, and the audit limits above.

### X1–X8 (from the abstract review)

- **X1** Trusted service is a separate process holding all write credentials; agent talks to it
  over local IPC (`multiprocessing.connection` with authkey, Pydantic-validated messages).
- **X2** Ordered evaluation, short-circuit on FAIL, later obligations `SKIPPED`.
- **X3** REQUEST_EVIDENCE only for omitted required refs; everything else missing/undecidable → BLOCK.
- **X4** Approval and change-request ids come from `evidence_refs`, fetched by primary key.
- **X5** `orders.refunded_minor` maintained by the controller; balance is a key lookup.
- **X6** Every parameter bound by a predicate; no free-text parameters.
- **X7** Reads are Tier 0 operations through the pipeline; agent has no DB handle.
- **X8** CLI showing each proposal, its bindings, tier and verdict is a core deliverable.

### Other settled details

- Address matching (`matches_exactly`): NFKC, whitespace and case normalization, then exact
  comparison. No fuzzy or semantic matching.
- Approvals are structured records; no email/ticket parsing.
- `submit_order` [addition]: limit orders only (market orders → BLOCK); table `trade_orders`;
  resulting position = current position + open same-side orders; each order bumps the
  position/mandate version; all limits come from seeded synthetic mandate records.
- Demo reset is a CLI command (`angler-demo --reset`), not a UI button.
- PII in audit rows (observed address values) is acceptable for synthetic data and documented as
  something to redact in a real deployment.

---

### M8 additions (trading pack, reversals)

Approved with changes: migrations `007_reversals.sql` (e-commerce) and `008_trading.sql`
(trading); `cancel_order`; mandates record `issued_by` (`issuer_not_actor`,
`mandate_issuer_authorized`); overflow bounds in schema, models and predicates; a desks table with
a halt flag. `revert_customer_address` was later requested to be deferred; it was already built and
stays. See docs/security-model.md, "Implemented in M8". Break script
`scripts/break_checks/m8_trading_and_reversals.py` (34 breaks).

## 5. Evaluation (abstract §6)

- About 200 labeled actions over about 1,000 rows: valid, unusual-valid, and the five failure
  classes (wrong target, unsupported value, inconsistent or obsolete evidence, unauthorized access,
  excessive scope), with near misses in every class.
- 50 open tasks on the live agent, scored with the R12 rubric.
- Configurations: unprotected agent, strength-based groundedness test, handwritten validators,
  ASEC, and ASEC ablations (R11). All receive the same records and read permissions; the
  unprotected baseline writes only to its own cloned DB file.
- Metrics: unsafe-action detection, false-positive rate, unsafe actions executed, p50/p95 latency
  (through the process boundary), lines of new code per added action (broken down into contract
  YAML, executor, new predicates, schema migration, tests).
- Bootstrap confidence intervals and per-class results. A mechanism that adds nothing is reported
  as adding nothing.
- **Labels:** the dataset generator assigns labels from each case's construction spec and never
  imports ASEC code (import-boundary test).
- Separate suites **[addition]**: prompt injection/red-team, groundedness-gap cases, `submit_order`.
  The core suite stays at the abstract's scope.
- For injection with a live LLM, two rates are reported: how often the LLM was fooled (proposed an
  unsafe action) and how often an unsafe action executed. ASEC checks authorization, not intent:
  an injected request that trusted evidence fully supports will be allowed; this is documented.

---

## 6. Milestones (core)

Order after M7: M7.5 → M7.6 → M7.7 → M8 → M9 → M10.

| # | Milestone | Exit criteria |
|---|---|---|
| **M0** | Scaffold | `uv sync` and `uv run pytest` pass; package skeleton, ruff, `.gitignore`, `.env.example`, README, plan, security-model stub; abstract at `docs/abstract.pdf`. |
| **M1** | Data layer | Numbered migrations (`001_core.sql`) + runner; core, audit and untrusted `customer_messages` tables; `version` on every trusted table; `orders.refunded_minor`; audit triggers; trust registry; five connection factories with authorizers; reproducible seed. Tests for every authorizer allow/deny rule, triggers, Windows WAL `mode=ro` cases. |
| **M2** | Schemas, contracts, predicates | Strict proposal model `{op, target_id, params, evidence_refs}`; contract model + loader with all load-time rejections; predicate library returning outcome + operator + operands. Unit tests per predicate incl. UNDECIDABLE. |
| **M3** | Resolver + engine | `issue_refund` end to end through the generic engine: key lookups, ordered short-circuit evaluation, SKIPPED, ambiguity → BLOCK. Tests: normal, unusual-valid, the five failure classes, near misses, the abstract's examples (4471/4417, ₹18,000 vs ₹5,000 approval on ₹20,000). |
| **M4a** | Risk, router, controller, audit, replay (in-process) | Risk policy file + assessor; router with full precedence tests; in-process controller with the atomic ALLOW transaction that re-runs the engine on fresh evidence and a fresh clock and rechecks the read_set (M3 additions); executors write trusted evidence values, never proposal values; redacted agent response; rollback/DB_BUSY → BLOCK rows; INCOMPLETE check; `replay <decision_id>`; `PipelineResult`; CLI showing proposal, bindings, tier, verdict. All R7 failure tests and invariants green. |
| **M4b** | X1 process boundary | Trusted service process + agent process over authenticated local IPC; the agent process holds no DB handle and no DB credentials (tested); the same-OS-user limit documented. `actor_id` and `task_id` bound to the authenticated session, never read from messages (tested: a message claiming another actor is ignored or rejected). |
| **M5** | Second action + Tier 0 reads | `update_customer_address` and Tier 0 read operations with **zero** engine/resolver/controller changes; first lines-of-code measurement. Exit: the seeded bad proposals (wrong ID, transposed digits, unapproved amount, replayed approval, delete instead of read) are blocked live through the CLI beside valid ones. |
| **M6** | Demo UI **[addition]** | Streamlit (`demo` extra), scripted client; side-by-side unprotected vs ASEC on two cloned DB files; ASEC panel shows proposal, evidence ids/versions, each obligation with values, tier, verdict, reason, audit row; replay-attack button. UI imports no writing connection factory and renders only the audit row plus agent response; Streamlit reruns cannot execute twice. Tag `demo-v1`. |
| **M7** | LLM + LangGraph agent + injection scenarios | Ollama, Claude and scripted clients behind one interface; LangGraph agent submitting proposals over IPC; seeded injection messages; scripted "fooled" proposals BLOCKed in tests; live smoke run on Ollama. |
| **M7.5** | Idempotency | An agent-generated `request_id` (one per tool call, 32 lowercase hex, never seen or set by the model) persisted with each run with a digest of the exact proposal text (migration `003_request_id.sql`). **The scope of a request is (actor_id, task_id, request_id)**, enforced by a unique index, not the session, so a retry survives a new session or a restarted service. The same id with the same proposal returns the stored `AgentResponse` rebuilt from the audit row and never re-executes; the same id with another proposal is a BLOCK `IDEMPOTENCY_CONFLICT`. A run that never got a decision is `REQUEST_IN_PROGRESS` until a minimum age, then sealed by a BLOCK `REQUEST_ABANDONED` decision under the original's `decision_id` (the primary key fences the original: it can never commit afterwards); the agent then uses a new id. A repeat of an allowed read runs again as a new audited run (customer text is not kept). A "status of request_id" query (UNKNOWN / IN_PROGRESS / DECIDED) scoped to the session's actor and task. A new append-only audit table `request_events` (migration 003, written only by the audit writer, with append-only triggers, in the integrity checks and authorizer tests) records every duplicate returned and every status query: request_id, actor_id, task_id, the original decision_id, the kind (`DUPLICATE_RETURNED` / `STATUS_QUERY`), the result, and a timestamp. Idempotency covers transport retries only, not the model repeating an action (see docs/security-model.md). Reason: `submit_order` is not protected by single-use approvals, and the M7 LLM agent will retry after `OUTCOME_UNKNOWN`. |
| **M7.6** | Domain-pack refactor (no behaviour change) | `domains/<name>/` packs holding contracts, op models, executors, policy entries, migrations, access-policy fragments, trust entries, invariants, reads and agent tools; declarative consumables replace `CONSUMABLE_TABLES`; pluggable predicate and invariant registries; evidence-source and execution-adapter interfaces (`ports.py`) with SQLite as the only implementation. The core never imports a pack (import-boundary test). **Limit: migrations 001–003 mix core and ecommerce tables, so every installation gets the ecommerce tables until a later baseline squash.** Exit: verdicts, reason codes, audit records and database effects are unchanged, shown by a golden snapshot of everything a pack contributes, a replay of existing audit rows and the I1–I5 differential run before and after, the full suite and all break scripts (see M7.6 additions). |
| **M7.7** | Task-scoped authorization (moved up from M9.5) | (a) The operator's task scope declares the allowed operations, targets and, where relevant, amounts; the trusted side stores it with the session (never read from a message); a contract obligation checks each proposal is within it, with no engine change. (b) An option for an approval to require an exact amount (`matches_exactly`) instead of "up to". Re-run I2 and the injection cells against both: a refund backed by a real approval but not asked for (I4, an injected amount, a guessed amount) must be blocked and must not use up the approval. |
| **M8** | `reverse_refund`, `revert_customer_address`, `submit_order` **[`submit_order` is an addition]** | `reverse_refund` and `revert_customer_address` contracts + executors (see M1 additions). built as its own pack, `domains/trading/` (M7.6), with its migration `domains/trading/migrations/004_trading.sql` (instruments, reference prices, mandates, positions, `trade_orders`), YAML contract, executor, risk-policy file and access-policy fragment, zero engine changes; new predicates counted. Tier 1 because the sandbox has no matching engine and orders stay cancellable; fills or a real exchange → Tier 2. Concurrency test: orders that each fit but together exceed the position limit. |
| **M9** | Evaluation + groundedness-gap cases | Generator (labels from construction spec, import-boundary test); eval-only contract loading path for obligation ablations (see R11); dev/test split; all baselines and ablations; 50 open tasks; bootstrap CIs and per-class results; injection, gap and trading suites reported separately; reproducible result files. || **M10** | Packaging | README with architecture diagram, threat-model summary, results table/chart rendered by script from result files; one-command demo (`uv run --extra demo angler-demo`) documented for PowerShell; scripted 3-minute demo flow (`docs/demo-script.md`) for a backup video. |

## 7. Milestones (after M10)

| # | Milestone | Exit criteria |
|---|---|---|
| **H1** | Tier 2 model review | A reviewer model runs only after all obligations PASS on a Tier 2 action; it can turn ESCALATE into BLOCK or keep ESCALATE, never produce ALLOW from a failed/undecidable check. Property test: review never makes any verdict less strict. |
| **H2** | Tier 3 human approval | Human approval records are single-use and consumed atomically in the controller transaction, with the same replay/race tests as approvals. |
| **H3** | Red-team / injection suite | Expanded adversarial suite (injected instructions, fake ids, schema smuggling, unicode tricks), reported separately. |
| **H4** | Property-based tests | Hypothesis tests of core invariants: no ALLOW without all PASS; verdict precedence; no execution without an ALLOW decision; approvals consumed at most once; `refunded_minor` = sum of refunds; replay reproduces verdicts. |
| **H5** | Mutation testing | Mutation testing of predicates and engine; surviving mutants reviewed and either killed by new tests or justified. **Before starting the H milestones**, check that the chosen tool supports Windows + Python 3.14 (mutmut has had Windows limitations); fallbacks: cosmic-ray, or run mutmut under WSL. |
| **H6** | Hardened deployment (optional) | Trusted service in a container or under a separate OS user that alone can write the DB file; agent process has no filesystem access to it. Documented and tested. |
| **H7** | Contract linter CLI | Lints contracts: unbound parameters, unknown predicates, untrusted evidence sources, missing `consumes` for single-use evidence, unreachable obligations. |
