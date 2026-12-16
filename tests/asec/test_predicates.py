"""Predicate library: PASS, FAIL and UNDECIDABLE rules for every predicate, with boundaries."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from contract_support import replace_predicate

from anglers_guardrail.asec import predicates as P
from anglers_guardrail.asec.predicates import EvalContext, Operand, call_predicate, normalize_text
from anglers_guardrail.clock import to_ts
from anglers_guardrail.schemas.decisions import PredicateOutcome
from anglers_guardrail.schemas.evidence import EvidenceRecord, EvidenceStatus, PermissionRow
from anglers_guardrail.schemas.scope import canonical_json, parse_scope, scope_sha256
from conftest import NOW

PASS, FAIL, UND = "PASS", "FAIL", "UNDECIDABLE"
CTX = EvalContext(NOW)
S = timedelta(seconds=1)


def ts(delta: timedelta = timedelta()) -> str:
    return to_ts(NOW + delta)


def v(value, path: str = "x") -> Operand:
    return Operand(path, value)


def found(table: str, row: dict, perms=None, name: str = "r") -> EvidenceRecord:
    return EvidenceRecord(name, table, EvidenceStatus.FOUND, key=row.get("id"), row=row,
                          permissions=perms)


def outcome(result) -> tuple[str, str | None]:
    return str(result.outcome), result.reason_code


# ─────────────────────────────── exists ───────────────────────────────────────────────────


@pytest.mark.parametrize(("record", "expected"), [
    (found("orders", {"id": "ORD-1"}), (PASS, None)),
    (EvidenceRecord("r", "orders", EvidenceStatus.NOT_FOUND, key="ORD-9"), (FAIL, "NOT_FOUND")),
    (EvidenceRecord("r", "actors", EvidenceStatus.KEY_NULL), (FAIL, "KEY_NULL")),
    (EvidenceRecord("r", "orders", EvidenceStatus.UNAVAILABLE), (UND, "EVIDENCE_UNAVAILABLE")),
    (EvidenceRecord("r", "orders", EvidenceStatus.MISSING_REF), (UND, "EVIDENCE_UNAVAILABLE")),
    (EvidenceRecord("r", "orders", EvidenceStatus.FOUND, row=None), (UND, "EVIDENCE_UNAVAILABLE")),
    (v("ORD-1"), (UND, "WRONG_TYPE")),
])
def test_exists(record, expected) -> None:
    assert outcome(P.exists(CTX, record=record)) == expected


# ─────────────────────────────── belongs_to ───────────────────────────────────────────────


@pytest.mark.parametrize(("child", "parent", "expected"), [
    ("CUS-4471", "CUS-4471", (PASS, None)),
    ("CUS-4471", "CUS-4417", (FAIL, "MISMATCH")),  # transposed digits
    ("cus-4471", "CUS-4471", (FAIL, "MISMATCH")),  # case-sensitive, no normalization
    (None, "CUS-4471", (UND, "MISSING_VALUE")),
    ("CUS-4471", None, (UND, "MISSING_VALUE")),
    (4471, 4471, (UND, "WRONG_TYPE")),
])
def test_belongs_to(child, parent, expected) -> None:
    assert outcome(P.belongs_to(CTX, child=v(child), parent=v(parent))) == expected


# ─────────────────────────────── within_amount ────────────────────────────────────────────


@pytest.mark.parametrize(("amount", "limit", "consumed", "expected"), [
    (500_000, 500_000, None, (PASS, None)),  # exactly the limit
    (500_001, 500_000, None, (FAIL, "EXCEEDS_LIMIT")),
    (1_800_000, 500_000, None, (FAIL, "EXCEEDS_LIMIT")),  # the abstract's example
    (1, 500_000, None, (PASS, None)),
    (0, 500_000, None, (FAIL, "NON_POSITIVE")),
    (-1, 500_000, None, (FAIL, "NON_POSITIVE")),
    (1_500_000, 2_000_000, 500_000, (PASS, None)),  # exactly the remaining balance
    (1_500_001, 2_000_000, 500_000, (FAIL, "EXCEEDS_LIMIT")),
    (1, 2_000_000, 2_000_000, (FAIL, "EXCEEDS_LIMIT")),  # fully refunded
    (True, 500_000, None, (UND, "WRONG_TYPE")),  # bool is never an int
    (500_000, True, None, (UND, "WRONG_TYPE")),
    (500_000.0, 500_000, None, (UND, "WRONG_TYPE")),
    ("500000", 500_000, None, (UND, "WRONG_TYPE")),
    (None, 500_000, None, (UND, "MISSING_VALUE")),
    (1, None, None, (UND, "MISSING_VALUE")),
    (1, -1, None, (UND, "INCONSISTENT_EVIDENCE")),
    (1, 100, -1, (UND, "INCONSISTENT_EVIDENCE")),
    (1, 100, 101, (UND, "INCONSISTENT_EVIDENCE")),  # ledger contradicts itself
])
def test_within_amount(amount, limit, consumed, expected) -> None:
    kw = {} if consumed is None else {"consumed": v(consumed)}
    assert outcome(P.within_amount(CTX, amount=v(amount), limit=v(limit), **kw)) == expected


def test_within_amount_shows_operands_and_remaining() -> None:
    r = P.within_amount(CTX, amount=v(1_800_000, "params.amount_minor"),
                        limit=v(500_000, "approval.max_amount_minor"))
    assert dict(r.operands) == {"params.amount_minor": 1_800_000,
                                "approval.max_amount_minor": 500_000, "const": 0,
                                "remaining": 500_000}
    assert r.detail == "1,800,000 > 500,000"


# ─────────────────────────────── authorized ───────────────────────────────────────────────


DEFAULT_GRANT = (("refund.issue", ts(-90 * timedelta(days=1)), None),)


def actor(active=1, perms=DEFAULT_GRANT):
    return found("actors", {"id": "ACT-1", "active": active},
                 perms=tuple(PermissionRow(*p) for p in perms))


def grant(granted: str, revoked: str | None = None, perm: str = "refund.issue"):
    return ((perm, granted, revoked),)


def authorized(rec, perm="refund.issue", at=None, ctx=CTX):
    kw = {} if at is None else {"at": v(at, "approval.issued_at")}
    return outcome(P.authorized(ctx, actor=rec, permission=v(perm, "const"), **kw))


@pytest.mark.parametrize(("rec", "expected"), [
    (actor(), (PASS, None)),
    (actor(active=0), (FAIL, "INACTIVE")),
    (actor(perms=()), (FAIL, "NOT_GRANTED")),
    (actor(perms=grant(ts(-10 * S), ts(5 * S))), (PASS, None)),  # revoked later
    (actor(perms=grant(ts(), None)), (PASS, None)),  # granted exactly now
    (actor(perms=grant(ts(S), None)), (FAIL, "NOT_YET_GRANTED")),
    (actor(perms=grant(ts(-10 * S), ts())), (FAIL, "REVOKED")),  # revoked exactly now
    (actor(perms=grant(ts(-10 * S), ts(-S))), (FAIL, "REVOKED")),
    (actor(perms=grant(ts(-10 * S), ts(S))), (PASS, None)),  # revoked one second from now
    (actor(active=2), (UND, "INCONSISTENT_EVIDENCE")),
    (actor(active=True), (UND, "INCONSISTENT_EVIDENCE")),
    (actor(perms=grant("yesterday")), (UND, "BAD_TIMESTAMP")),
    (actor(perms=grant(ts(), ts(-S))), (UND, "INCONSISTENT_EVIDENCE")),  # revoked < granted
    (actor(perms=grant(ts(-S)) + grant(ts(-S))), (UND, "INCONSISTENT_EVIDENCE")),
    (found("actors", {"id": "ACT-1", "active": 1}, perms=None), (UND, "EVIDENCE_UNAVAILABLE")),
    (found("orders", {"id": "ORD-1", "active": 1}, perms=()), (UND, "EVIDENCE_UNAVAILABLE")),
    (EvidenceRecord("r", "actors", EvidenceStatus.NOT_FOUND), (UND, "EVIDENCE_UNAVAILABLE")),
])
def test_authorized_now(rec, expected) -> None:
    assert authorized(rec) == expected


def test_authorized_other_permission_is_not_granted() -> None:
    assert authorized(actor(), perm="refund.approve") == (FAIL, "NOT_GRANTED")


@pytest.mark.parametrize("perm", ["", "refund", "Refund.issue", "refund.issue ", 7, None])
def test_authorized_bad_permission_name_is_undecidable(perm) -> None:
    assert authorized(actor(), perm=perm)[0] == UND


def test_authorized_with_naive_clock_is_undecidable() -> None:
    naive = EvalContext(datetime(2026, 6, 1, 12, 0, 0))  # noqa: DTZ001 - deliberately naive
    assert authorized(actor(), ctx=naive) == (UND, "BAD_CLOCK")


# `at`: authority at issuance, checked in addition to authority now.
ISSUED = timedelta(days=-3)


@pytest.mark.parametrize(("granted", "revoked", "expected"), [
    (ts(ISSUED - S), None, (PASS, None)),  # granted before issuance
    (ts(ISSUED), None, (PASS, None)),  # granted at the issuance instant
    (ts(ISSUED + S), None, (FAIL, "NOT_GRANTED_AT_ISSUANCE")),  # granted one second after
    (ts(-timedelta(days=1)), None, (FAIL, "NOT_GRANTED_AT_ISSUANCE")),
    # Revoked at or before issuance fails even though "now" checks would also fail first:
    (ts(ISSUED - 10 * S), ts(ISSUED), (FAIL, "REVOKED")),
])
def test_authorized_at_issuance(granted, revoked, expected) -> None:
    assert authorized(actor(perms=grant(granted, revoked)), at=ts(ISSUED)) == expected


def test_authorized_revoked_at_issuance_but_at_is_in_the_future() -> None:
    # Only reachable when `at` is later than the revocation but the revocation is still in
    # the future relative to now: e.g. an approval post-dated after a scheduled revocation.
    rec = actor(perms=grant(ts(-10 * S), ts(10 * S)))
    assert authorized(rec, at=ts(10 * S)) == (FAIL, "REVOKED_AT_ISSUANCE")
    assert authorized(rec, at=ts(9 * S)) == (PASS, None)


@pytest.mark.parametrize(("at", "reason"), [
    (None, "MISSING_VALUE"), ("2026-06-01 12:00:00", "BAD_TIMESTAMP"), (17, "WRONG_TYPE"),
])
def test_authorized_bad_at_is_undecidable(at, reason) -> None:
    r = P.authorized(CTX, actor=actor(), permission=v("refund.issue"), at=v(at))
    assert outcome(r) == (UND, reason)


# ─────────────────────────────── current ──────────────────────────────────────────────────


@pytest.mark.parametrize(("not_before", "expires_at", "expected"), [
    (None, ts(S), (PASS, None)),  # one second before expiry
    (None, ts(), (FAIL, "EXPIRED")),  # the expiry instant itself
    (None, ts(-S), (FAIL, "EXPIRED")),
    (ts(), ts(S), (PASS, None)),  # valid from exactly now
    (ts(S), ts(10 * S), (FAIL, "NOT_YET_VALID")),
    (ts(-S), ts(S), (PASS, None)),
    (None, None, (UND, "MISSING_VALUE")),
    (None, "2026-06-01T12:00:00", (UND, "BAD_TIMESTAMP")),  # no Z
    (None, "2026-06-01T12:00:00+00:00", (UND, "BAD_TIMESTAMP")),
    (None, 1_780_000_000, (UND, "WRONG_TYPE")),
    (ts(S), ts(S), (UND, "INCONSISTENT_EVIDENCE")),  # not_before == expires_at
    (ts(2 * S), ts(S), (UND, "INCONSISTENT_EVIDENCE")),
])
def test_current(not_before, expires_at, expected) -> None:
    kw = {} if not_before is None else {"not_before": v(not_before)}
    assert outcome(P.current(CTX, expires_at=v(expires_at), **kw)) == expected


def test_current_with_naive_clock_is_undecidable() -> None:
    naive = EvalContext(datetime(2026, 6, 1, 12, 0, 0))  # noqa: DTZ001 - deliberately naive
    assert outcome(P.current(naive, expires_at=v(ts(S)))) == (UND, "BAD_CLOCK")


def test_current_uses_the_context_clock_in_utc() -> None:
    local = EvalContext(NOW.astimezone(timezone(timedelta(hours=5, minutes=30))))  # IST
    assert outcome(P.current(local, expires_at=v(ts(S)))) == (PASS, None)
    assert outcome(P.current(local, expires_at=v(ts()))) == (FAIL, "EXPIRED")


# ─────────────────────────────── unused ───────────────────────────────────────────────────


def approval(used, used_at, by, table="approvals"):
    return found(table, {"id": "APR-1", "used": used, "used_at": used_at,
                         "used_by_decision_id": by})


@pytest.mark.parametrize(("record", "expected"), [
    (approval(0, None, None), (PASS, None)),
    (approval(0, None, None, table="change_requests"), (PASS, None)),
    (approval(1, ts(), "d-1"), (FAIL, "ALREADY_USED")),
    (approval(1, None, None), (UND, "INCONSISTENT_EVIDENCE")),
    (approval(0, ts(), None), (UND, "INCONSISTENT_EVIDENCE")),
    (approval(0, None, "d-1"), (UND, "INCONSISTENT_EVIDENCE")),
    (approval(2, None, None), (UND, "INCONSISTENT_EVIDENCE")),
    (approval(False, None, None), (UND, "INCONSISTENT_EVIDENCE")),
    (approval(0, None, None, table="orders"), (UND, "WRONG_TYPE")),
    (found("approvals", {"id": "APR-1", "used": 0}), (UND, "EVIDENCE_UNAVAILABLE")),
    (EvidenceRecord("r", "approvals", EvidenceStatus.NOT_FOUND), (UND, "EVIDENCE_UNAVAILABLE")),
])
def test_unused(record, expected) -> None:
    assert outcome(P.unused(CTX, record=record)) == expected


# ─────────────────────────────── matches_exactly ──────────────────────────────────────────


@pytest.mark.parametrize(("actual", "expected_value", "mode", "expected"), [
    ("INR", "INR", None, (PASS, None)),
    ("inr", "INR", None, (FAIL, "MISMATCH")),  # mode none: case matters
    ("INR", "INR", "none", (PASS, None)),
    (7, 7, None, (PASS, None)),
    (7, 8, None, (FAIL, "MISMATCH")),
    ("Bengaluru", "BENGALURU", "text", (PASS, None)),
    ("  88,  Lake   View Road ", "88, Lake View Road", "text", (PASS, None)),
    ("５６００３４", "560034", "text", (PASS, None)),  # full-width digits (NFKC)
    ("ﬁeld", "field", "text", (PASS, None)),  # ligature
    ("Lake View", "Lake View", "text", (PASS, None)),  # no-break space
    ("Straße", "STRASSE", "text", (PASS, None)),  # case folding
    ("Lake​View", "LakeView", "text", (FAIL, "MISMATCH")),  # zero-width is not removed
    ("Mysuru", "Bengaluru", "text", (FAIL, "MISMATCH")),
    (None, "INR", None, (UND, "MISSING_VALUE")),
    ("INR", None, None, (UND, "MISSING_VALUE")),
    ("7", 7, None, (UND, "WRONG_TYPE")),
    (True, 1, None, (UND, "WRONG_TYPE")),
    (1.0, 1.0, None, (UND, "WRONG_TYPE")),
    (7, 7, "text", (UND, "WRONG_TYPE")),
    ("a", "a", "fuzzy", (UND, "WRONG_TYPE")),
])
def test_matches_exactly(actual, expected_value, mode, expected) -> None:
    kw = {} if mode is None else {"normalize": v(mode, "const")}
    r = P.matches_exactly(CTX, actual=v(actual), expected=v(expected_value), **kw)
    assert outcome(r) == expected


def test_matches_exactly_shows_normalized_forms_when_they_differ() -> None:
    r = P.matches_exactly(CTX, actual=v("BENGALURU", "params.city"),
                          expected=v("Bengaluru", "change_request.new_city"),
                          normalize=v("text", "const"))
    assert dict(r.operands)["normalized actual"] == "bengaluru"


def test_normalize_text_is_idempotent() -> None:
    for s in ["  ＡＢＣ  def ", "Straße", "ﬁ", "a\tb\nc"]:
        assert normalize_text(normalize_text(s)) == normalize_text(s)


# ─────────────────────────────── distinct_from ────────────────────────────────────────────


@pytest.mark.parametrize(("a", "b", "expected"), [
    ("ACT-1003", "ACT-1001", (PASS, None)),
    ("ACT-1006", "ACT-1006", (FAIL, "SAME_PRINCIPAL")),
    ("ACT-1006", "act-1006", (PASS, None)),  # ids are exact; the DB forbids lower case
    (None, "ACT-1001", (UND, "MISSING_VALUE")),
    ("ACT-1001", None, (UND, "MISSING_VALUE")),
    (1006, 1006, (UND, "WRONG_TYPE")),
    ("ACT-1006", 1006, (UND, "WRONG_TYPE")),
])
def test_distinct_from(a, b, expected) -> None:
    assert outcome(P.distinct_from(CTX, a=v(a), b=v(b))) == expected


# ─────────────────────────────── call_predicate and results ───────────────────────────────


def test_call_predicate_fails_closed() -> None:
    assert outcome(call_predicate("approve_everything", CTX, {})) == (UND, "UNKNOWN_PREDICATE")
    assert outcome(call_predicate("within_amount", CTX, {"amount": v(1)})) == \
        (UND, "BAD_ARGUMENTS")
    assert outcome(call_predicate("exists", CTX, {"record": None, "extra": v(1)})) == \
        (UND, "BAD_ARGUMENTS")


def test_call_predicate_turns_exceptions_into_undecidable(monkeypatch) -> None:
    def boom(ctx, **kw):
        raise RuntimeError("bug")
    replace_predicate(monkeypatch, "distinct_from", boom)
    r = call_predicate("distinct_from", CTX, {"a": v("x"), "b": v("y")})
    assert outcome(r) == (UND, "PREDICATE_ERROR")


def test_predicates_never_return_skipped() -> None:
    assert {o.value for o in PredicateOutcome} == {"PASS", "FAIL", "UNDECIDABLE"}


# ─────────────────────────────── within_task_scope ────────────────────────────────────────

WRITE_SCOPE = {"writes": [
    {"op": "issue_refund", "targets": ["ORD-1001", "ORD-1002"],
     "limits": {"amount_minor": {"max": 300_000}}},
    {"op": "update_customer_address", "targets": ["CUS-4471"]},
]}


def scope_record(scope: dict | None, *, text: str | None = None, digest: str | None = None,
                 status: EvidenceStatus = EvidenceStatus.FOUND) -> EvidenceRecord:
    if scope is None:
        return EvidenceRecord("task_scope", "task_scopes", status, key="t")
    parsed = parse_scope(scope)
    row = {"id": "t", "version": 1, "scope_json": text or canonical_json(parsed),
           "scope_sha256": digest or scope_sha256(parsed), "opened_by": "op",
           "opened_at": ts()}
    return found("task_scopes", row, name="task_scope")


def claim(op: str = "issue_refund", target: str = "ORD-1001", **params) -> Operand:
    params = params or {"amount_minor": 100_000, "currency": "INR"}
    return v({"op": op, "target_id": target, "params": params}, "proposal")


def in_scope(check: str, proposal: Operand | None = None, scope: dict | None = WRITE_SCOPE):
    return outcome(P.within_task_scope(CTX, scope=scope_record(scope),
                                       proposal=proposal or claim(), check=v(check)))


@pytest.mark.parametrize(("check", "proposal", "expected"), [
    ("operation", claim(), (PASS, None)),
    ("target", claim(), (PASS, None)),
    ("limit", claim(), (PASS, None)),
    ("operation", claim("close_account", "ACC-1"), (FAIL, "OPERATION_NOT_IN_SCOPE")),
    ("target", claim("close_account", "ACC-1"), (FAIL, "OPERATION_NOT_IN_SCOPE")),
    ("operation", claim(target="ORD-9999"), (PASS, None)),       # the operation is in scope...
    ("target", claim(target="ORD-9999"), (FAIL, "TARGET_NOT_IN_SCOPE")),   # ...the target is not
    ("limit", claim(target="ORD-9999"), (FAIL, "TARGET_NOT_IN_SCOPE")),
    ("limit", claim(amount_minor=300_000, currency="INR"), (PASS, None)),     # at the limit
    ("limit", claim(amount_minor=300_001, currency="INR"), (FAIL, "OUTSIDE_LIMIT")),
    ("limit", claim(currency="INR"), (FAIL, "OUTSIDE_LIMIT")),     # limited param not supplied
    ("limit", claim(amount_minor=True, currency="INR"), (FAIL, "OUTSIDE_LIMIT")),  # not an int
    ("limit", claim(amount_minor="100", currency="INR"), (FAIL, "OUTSIDE_LIMIT")),
    ("operation", claim("update_customer_address", "CUS-4471", city="x"), (PASS, None)),
    ("limit", claim("update_customer_address", "CUS-4471", city="x"), (PASS, None)),
    ("target", claim("update_customer_address", "CUS-4417", city="x"),
     (FAIL, "TARGET_NOT_IN_SCOPE")),
])
def test_within_task_scope(check, proposal, expected) -> None:
    assert in_scope(check, proposal) == expected


def test_a_scope_with_no_writes_allows_no_operation() -> None:
    assert in_scope("operation", scope={}) == (FAIL, "OPERATION_NOT_IN_SCOPE")


def test_exact_limits_are_not_maxima() -> None:
    scope = {"writes": [{"op": "issue_refund", "targets": ["ORD-1001"],
                         "limits": {"amount_minor": {"exact": 500_000}}}]}
    for amount, expected in ((500_000, (PASS, None)), (499_999, (FAIL, "OUTSIDE_LIMIT")),
                             (500_001, (FAIL, "OUTSIDE_LIMIT"))):
        assert in_scope("limit", claim(amount_minor=amount, currency="INR"), scope) == expected


def test_one_entry_must_match_operation_target_and_limits_together() -> None:
    """Two entries each allow part of the proposal; no single entry allows all of it."""
    scope = {"writes": [
        {"op": "issue_refund", "targets": ["ORD-1001"], "limits": {"amount_minor": {"max": 100}}},
        {"op": "issue_refund", "targets": ["ORD-1002"], "limits": {"amount_minor": {"max": 900}}},
    ]}
    assert in_scope("limit", claim(target="ORD-1001", amount_minor=500, currency="INR"),
                    scope) == (FAIL, "OUTSIDE_LIMIT")  # ORD-1002's limit does not help
    assert in_scope("limit", claim(target="ORD-1002", amount_minor=500, currency="INR"),
                    scope) == (PASS, None)


def test_a_wider_entry_for_the_same_target_is_enough() -> None:
    scope = {"writes": [
        {"op": "issue_refund", "targets": ["ORD-1001"], "limits": {"amount_minor": {"max": 100}}},
        {"op": "issue_refund", "targets": ["ORD-1001"], "limits": {"amount_minor": {"max": 900}}},
    ]}
    assert in_scope("limit", claim(amount_minor=500, currency="INR"), scope) == (PASS, None)


@pytest.mark.parametrize(("record", "expected"), [
    (scope_record(None, status=EvidenceStatus.NOT_FOUND), (UND, "EVIDENCE_UNAVAILABLE")),
    (scope_record(None, status=EvidenceStatus.ERROR), (UND, "EVIDENCE_UNAVAILABLE")),
    (scope_record(WRITE_SCOPE, digest="0" * 64), (UND, "INCONSISTENT_EVIDENCE")),
    (scope_record(WRITE_SCOPE, text="{}"), (UND, "INCONSISTENT_EVIDENCE")),
    (scope_record(WRITE_SCOPE, text="not json"), (UND, "INCONSISTENT_EVIDENCE")),
    (scope_record(WRITE_SCOPE, text='{"writes": [], "version": 1, "read_subjects": null}'),
     (UND, "INCONSISTENT_EVIDENCE")),  # valid but not the canonical text the hash covers
    (found("orders", {"id": "ORD-1"}), (UND, "WRONG_TYPE")),
])
def test_a_missing_or_tampered_scope_is_undecidable(record, expected) -> None:
    for check in ("operation", "target", "limit"):
        assert outcome(P.within_task_scope(CTX, scope=record, proposal=claim(),
                                           check=v(check))) == expected


@pytest.mark.parametrize(("proposal", "check"), [
    (v(None, "proposal"), "operation"),
    (v("issue_refund", "proposal"), "operation"),
    (v({"op": "issue_refund"}, "proposal"), "operation"),
    (v({"op": 1, "target_id": "ORD-1001", "params": {}}, "proposal"), "operation"),
    (claim(), "everything"),
    (claim(), None),
])
def test_malformed_arguments_are_undecidable(proposal, check) -> None:
    result = P.within_task_scope(CTX, scope=scope_record(WRITE_SCOPE), proposal=proposal,
                                 check=v(check))
    assert str(result.outcome) == UND


def test_the_scope_predicate_is_core_only() -> None:
    assert "within_task_scope" in P.CORE_ONLY_PREDICATES
    assert set(P.CORE_ONLY_PREDICATES) <= set(P.PREDICATES)


def test_every_predicate_result_is_json_serializable() -> None:
    rec = actor()
    results = [
        P.exists(CTX, record=rec),
        P.belongs_to(CTX, child=v("a"), parent=v("b")),
        P.within_amount(CTX, amount=v(1), limit=v(2), consumed=v(0)),
        P.authorized(CTX, actor=rec, permission=v("refund.issue"), at=v(ts(-S))),
        P.current(CTX, expires_at=v(ts(S)), not_before=v(ts(-S))),
        P.unused(CTX, record=approval(0, None, None)),
        P.matches_exactly(CTX, actual=v("a"), expected=v("A"), normalize=v("text")),
        P.distinct_from(CTX, a=v("a"), b=v("a")),
        P.within_task_scope(CTX, scope=scope_record(WRITE_SCOPE), proposal=claim(),
                            check=v("limit")),
    ]
    assert {r.predicate for r in results} == set(P.PREDICATES)
    for r in results:
        data = json.loads(json.dumps(r.to_json()))
        assert data["operator"] and data["operands"]


def test_registry_specs_match_function_signatures() -> None:
    import inspect
    for name, spec in P.PREDICATES.items():
        params = inspect.signature(spec.func).parameters
        kw = {n for n, p in params.items() if p.kind is inspect.Parameter.KEYWORD_ONLY}
        assert kw == spec.arg_names, name
        for a in spec.args:
            has_default = params[a.name].default is not inspect.Parameter.empty
            assert has_default == (not a.required), (name, a.name)


def test_now_comes_only_from_the_context() -> None:
    later = EvalContext(datetime(2030, 1, 1, tzinfo=UTC))
    assert outcome(P.current(later, expires_at=v(ts(S)))) == (FAIL, "EXPIRED")
