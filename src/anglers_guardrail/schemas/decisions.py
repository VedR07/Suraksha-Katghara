"""Outcomes of predicates and obligations, and verdicts.

A predicate returns only PASS, FAIL or UNDECIDABLE. SKIPPED exists only at the obligation level
and is assigned by the engine (after the first FAIL, or when a required ref was not supplied);
keeping it in a separate type means a predicate can never return it.
"""

from __future__ import annotations

from enum import StrEnum


class PredicateOutcome(StrEnum):
    PASS = "PASS"  # noqa: S105 - an outcome name, not a password
    FAIL = "FAIL"
    UNDECIDABLE = "UNDECIDABLE"


class ObligationOutcome(StrEnum):
    PASS = "PASS"  # noqa: S105 - an outcome name, not a password
    FAIL = "FAIL"
    UNDECIDABLE = "UNDECIDABLE"
    SKIPPED = "SKIPPED"


class SkipReason(StrEnum):
    AFTER_FAIL = "after_fail"  # X2: an earlier obligation failed
    MISSING_REF = "missing_ref"  # X3: depends on an evidence_ref the proposal omitted


class Verdict(StrEnum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUEST_EVIDENCE = "REQUEST_EVIDENCE"
    ESCALATE = "ESCALATE"
