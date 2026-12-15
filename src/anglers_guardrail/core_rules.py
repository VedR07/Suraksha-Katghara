"""The version of the core's mandatory rules.

Some rules are applied by the core to every contract of a kind, whatever the contract file says
(M7.7: every write carries the task-scope obligations). Contract files are hashed and old decisions
name the hash that decided them, so these rules cannot live in the files: they are versioned here
and recorded on every decision as `core_rules_version`.

  1  the rules before M7.7 (no mandatory obligations); every decision made before M7.7 is 1
  2  M7.7: the task-scope obligations are added to every write contract
  3  M7.7: the scope's evidence_refs pins are enforced (a fifth obligation, task_scope_ref)

A version is frozen from the moment a decision names it: its behaviour must never change, because
replay re-runs old decisions under the version that made them. A change to a rule is a new
version. tests/golden/core_rules_versions.json holds a fingerprint of every version's rules; the
test that compares it fails if an existing version is edited.

The live pipeline always uses CURRENT_CORE_RULES_VERSION; it has no path for an older one. Only
replay reads an older version, to re-run a decision under the rules that made it.
"""

from __future__ import annotations

CURRENT_CORE_RULES_VERSION = 3
FIRST_VERSION = 1
TASK_SCOPE_VERSION = 2  # the first version with the mandatory task-scope obligations
REF_PIN_VERSION = 3  # the first version that enforces evidence_refs pins in a scope


def check_version(version: object) -> int:
    """`version` if it is a rules version this code knows, else ValueError (replay refuses)."""
    if type(version) is not int or not FIRST_VERSION <= version <= CURRENT_CORE_RULES_VERSION:
        raise ValueError(f"unknown core rules version {version!r}")
    return version
