"""The two places the core touches a system of record: reading evidence and committing an ALLOW.

Interfaces only. SQLite is the one implementation (`evidence.resolver.SqliteEvidenceSource` and
`controller.controller.SqliteExecutionAdapter`); no other is planned in M7.6. A second one must
pass the same tests the SQLite one passes before a pack may use it.

Everything the engine decides rests on what an `EvidenceSource` returns, so a source is part of
the trust boundary: it may return only rows from tables the trust registry lists as evidence, it
must read all of one proposal's evidence in a single consistent snapshot, and it must report the
rows it read (the read set) with their versions so the commit can notice a change.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from anglers_guardrail.asec.contracts import Contract
    from anglers_guardrail.asec.verify import AsecResult
    from anglers_guardrail.clock import Clock
    from anglers_guardrail.controller.controller import CommitOutcome, DecisionFactory
    from anglers_guardrail.schemas.evidence import EvidenceBundle
    from anglers_guardrail.schemas.proposal import Proposal


@runtime_checkable
class EvidenceSource(Protocol):
    def resolve(self, contract: Contract, proposal: Proposal, *, actor_id: str,
                task_id: str | None = None) -> EvidenceBundle:
        """Fetch every evidence entry of `contract`, in dependency order, from one snapshot.
        `actor_id` and `task_id` come from the authenticated session, never from the proposal.
        Raises `evidence.resolver.ResolverError` (with `busy` set when the source was only
        locked) on any failure; the caller turns that into a BLOCK."""
        ...


@runtime_checkable
class ExecutionAdapter(Protocol):
    def commit_allow(self, *, contract: Contract, proposal: Proposal, actor_id: str,
                     task_id: str | None, decision_id: str, verified: AsecResult, clock: Clock,
                     make_decision: DecisionFactory) -> CommitOutcome:
        """Run the ALLOW for a proposal the router allowed: re-read the evidence, re-run the
        contract, consume single-use evidence, make the business write, and insert the ALLOW
        decision row and the execution row, as ONE atomic commit. Never raises: any failure is
        a CommitOutcome that did nothing.

        The rule an adapter must meet, and the one this protocol cannot check for it:

        An adapter whose effect cannot commit in the same SQLite transaction as the decision row
        (an external system, a real payment rail, an IAM change) must be classified Tier 2 or
        above, so the router answers ESCALATE and a human acts, or it must use an outbox: the
        decision row and an outbox row commit together, and a separate worker performs the
        effect and records it, so a crash leaves an effect that is pending, never one that is
        unrecorded. Such an adapter is never presented as atomic. A decision row whose effect can
        fail after the commit is not an ALLOW with an execution; the system does not claim one.
        """
        ...
