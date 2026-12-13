# Security model

Status: stub (M0). Filled in as each milestone lands; see [`plan.md`](plan.md) §4 R13.

Nothing in this document is a guarantee until the code and tests that back it exist.

## Planned scope

- Trust boundary: the untrusted agent process holds no database handle; a separate trusted service
  process holds all write credentials (X1, X7).
- Limit: both processes run as the same OS user. This is a process boundary, not OS-level
  privilege separation; anyone who can open the database file can bypass in-application controls.
- Guarantees apply only to actions submitted through the pipeline.
- Refund tiering assumes a sandbox with simulated effects (R1). A real payment rail would make
  refunds irreversible and move them to Tier 2 (ESCALATE).
- Audit log: append-only enforced in the application and by triggers; tamper-evident at most
  (with the optional hash chain), never tamper-proof (R7).
