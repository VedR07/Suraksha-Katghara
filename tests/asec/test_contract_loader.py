"""Contract loader: every load-time rule, each proven by a single change to a valid contract."""

from __future__ import annotations

import pytest
from contract_support import (
    ADDRESS_CONTRACT_TEXT,
    REFUND_CONTRACT_TEXT,
    REGISTRY,
    load,
)

from anglers_guardrail.asec.contracts import (
    Const,
    ContractError,
    PathArg,
    TrustRegistry,
    check_contract,
    contract_hash,
    load_contract_text,
    load_contracts,
)


def codes(text: str, op: str | None = "issue_refund", **kw) -> list[str]:
    result = check_contract(text, source="test.yaml", file_operation=op, registry=REGISTRY, **kw)
    return [i.code for i in result.issues]


def mutate(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, f"mutation target must occur exactly once: {old!r}"
    return text.replace(old, new)


def block(name: str, text: str = REFUND_CONTRACT_TEXT) -> str:
    """The three-line YAML block of one obligation. If it is absent, return a marker that
    `mutate` rejects, so a missing block fails its own test instead of test collection."""
    if f"  - name: {name}\n" not in text:
        return f"<no obligation block named {name}>"
    start = text.index(f"  - name: {name}\n")
    end = text.index("\n  - name:", start + 1) if "\n  - name:" in text[start + 1:] else None
    return text[start:end + 1] if end else text[start:]


def move_to_top(name: str, text: str = REFUND_CONTRACT_TEXT) -> str:
    b = block(name, text)
    text = text.replace(b, "", 1)
    return text.replace("require:\n", "require:\n" + b, 1)


# ─────────────────────────────── Shipped contracts ────────────────────────────────────────


def test_shipped_contracts_load_without_issues() -> None:
    loaded = load_contracts()
    assert dict(loaded.errors) == {}
    assert set(loaded.contracts) == {
        "issue_refund", "update_customer_address", "lookup_order", "lookup_customer",
        "lookup_customer_messages", "reverse_refund", "revert_customer_address",
        "submit_order", "cancel_order", "lookup_desk_notes"}


def test_address_contract_loads_without_issues() -> None:
    assert codes(ADDRESS_CONTRACT_TEXT, "update_customer_address") == []


def test_refund_contract_structure() -> None:
    c = load(REFUND_CONTRACT_TEXT, "issue_refund")
    assert list(c.evidence) == ["actor", "order", "approval", "approver"]
    assert c.evidence["approver"].keyed_from == "approval"
    assert c.consumes == "approval" and c.effect == "write" and c.target == "order"
    names = [o.name for o in c.obligations]
    assert names[:2] == ["actor_exists", "actor_authorized"]  # actor checks first
    assert names.index("approver_not_actor") > names.index("approver_exists")
    assert names.index("approver_not_actor") > names.index("approval_exists")
    approver_auth = next(o for o in c.obligations if o.name == "approver_authorized")
    assert approver_auth.args["at"] == PathArg("approval.issued_at", "approval", "issued_at")
    scope = next(o for o in c.obligations if o.name == "approval_for_operation")
    assert scope.args["expected"] == Const("issue_refund")


def test_obligations_depending_on_a_missing_ref_are_known_at_load_time() -> None:
    c = load(REFUND_CONTRACT_TEXT, "issue_refund")
    independent = {o.name for o in c.obligations if not o.refs}
    assert independent == {"actor_exists", "actor_authorized", "order_exists",
                           "currency_matches_order", "amount_within_remaining_balance"}


def test_trust_registry_comes_from_the_access_policy() -> None:
    trust = TrustRegistry.from_access_policy()
    assert "customer_address_history" in trust.evidence
    assert "customer_messages" in trust.untrusted
    assert {"pipeline_runs", "decisions", "executions", "request_events"} == set(trust.audit)
    assert not (trust.evidence & (trust.untrusted | trust.audit))


# ─────────────────────────────── One rule, one change ─────────────────────────────────────

R = REFUND_CONTRACT_TEXT
A = ADDRESS_CONTRACT_TEXT
APPROVAL_LINE = "approval: {table: approvals, key: evidence_refs.approval_id}"
APPROVER_LINE = "approver: {table: actors,    key: approval.approved_by, permissions: true}"
ORDER_LINE = "order:    {table: orders,    key: target_id}"
CURRENCY_ARGS = "{actual: params.currency, expected: order.currency}"
LIMIT = "limit: approval.max_amount_minor,"
AMOUNT_ARGS = ("{amount: params.amount_minor, limit: approval.max_amount_minor, "
               "mode: approval.amount_mode}")

MUTATIONS = {
    # L1
    "duplicate_yaml_key": (R, "effect: write\n", "effect: write\neffect: write\n",
                           "DUPLICATE_KEY"),
    "non_string_yaml_key": (R, "effect: write\n", "effect: write\n1: x\n", "YAML_INVALID"),
    "python_yaml_tag": (R, "effect: write\n", "effect: !!python/name:os.system write\n",
                        "YAML_INVALID"),
    "unknown_top_level_key": (R, "consumes: approval", "consumes: approval\nnotes: hi",
                              "SCHEMA_INVALID"),
    "yaml_bool_constant": (R, "{const: issue_refund}", "{const: yes}", "SCHEMA_INVALID"),
    "version_2": (R, "contract_version: 1", "contract_version: 2", "VERSION_UNSUPPORTED"),
    # L2
    "unknown_operation": (R, "operation: issue_refund", "operation: delete_order",
                          "UNKNOWN_OPERATION"),
    # L3
    "untrusted_table": (R, ORDER_LINE, "order:    {table: customer_messages, key: target_id}",
                        "UNTRUSTED_TABLE"),
    "audit_decisions": (R, ORDER_LINE, "order:    {table: decisions, key: target_id}",
                        "AUDIT_TABLE"),
    "audit_executions": (R, ORDER_LINE, "order:    {table: executions, key: target_id}",
                         "AUDIT_TABLE"),
    "audit_pipeline_runs": (R, ORDER_LINE, "order:    {table: pipeline_runs, key: target_id}",
                            "AUDIT_TABLE"),
    "unknown_table": (R, ORDER_LINE, "order:    {table: schema_migrations, key: target_id}",
                      "UNKNOWN_TABLE"),
    # L4
    "evidence_cycle": (R, APPROVAL_LINE, "approval: {table: approvals, key: approver.id}",
                       "EVIDENCE_CYCLE"),
    "ref_without_evidence": (R, APPROVAL_LINE, "approval: {table: approvals, key: approver.id}",
                             "REF_WITHOUT_EVIDENCE"),
    "unknown_ref": (R, "key: evidence_refs.approval_id", "key: evidence_refs.approval",
                    "UNKNOWN_REF"),
    "bad_key_source": (R, "key: approval.approved_by", "key: approval.approver",
                       "BAD_KEY_SOURCE"),
    "second_session_actor": (R, "key: approval.approved_by", "key: session.actor_id",
                             "SESSION_ACTOR"),
    "target_mismatch": (R, "target: order", "target: approval", "TARGET_MISMATCH"),
    "permissions_on_non_actor": (R, ORDER_LINE,
                                 "order:    {table: orders, key: target_id, permissions: true}",
                                 "PERMISSIONS_NOT_ACTOR"),
    # L5
    "unknown_predicate": (R, "predicate: belongs_to", "predicate: is_probably_fine",
                          "UNKNOWN_PREDICATE"),
    "duplicate_obligation": (R, "  - name: approval_unused", "  - name: approval_current",
                             "DUPLICATE_OBLIGATION"),
    "bad_obligation_name": (R, "  - name: approval_unused", "  - name: Approval-Unused",
                            "BAD_NAME"),
    "missing_arg": (R, AMOUNT_ARGS,
                    "{amount: params.amount_minor}", "MISSING_ARG"),
    "unknown_arg": (R, CURRENCY_ARGS, CURRENCY_ARGS[:-1] + ", strict: order.id}", "UNKNOWN_ARG"),
    "unknown_column": (R, LIMIT, "limit: approval.max_amount,", "UNKNOWN_FIELD"),
    "unknown_param": (R, "{amount: params.amount_minor, limit: approval",
                      "{amount: params.amount, limit: approval", "UNKNOWN_FIELD"),
    "bad_path": (R, "child: approval.order_id", "child: approval.order.id", "BAD_PATH"),
    "type_mismatch": (R, CURRENCY_ARGS, "{actual: params.currency, expected: order.total_minor}",
                      "TYPE_MISMATCH"),
    "at_not_a_timestamp": (R, "at: approval.issued_at", "at: approval.currency",
                           "TYPE_MISMATCH"),
    "timestamp_constant": (R, "at: approval.issued_at", "at: {const: '2026-01-01T00:00:00Z'}",
                           "TYPE_MISMATCH"),
    "record_required": (R, "args: {record: order}", "args: {record: orders}", "RECORD_REQUIRED"),
    "unused_on_non_consumable": (R, "predicate: unused\n    args: {record: approval}",
                                 "predicate: unused\n    args: {record: order}", "WRONG_TABLE"),
    "authorized_without_permissions": (R, APPROVER_LINE,
                                       "approver: {table: actors, key: approval.approved_by}",
                                       "NO_PERMISSIONS"),
    "bad_normalize_const": (R, CURRENCY_ARGS,
                            CURRENCY_ARGS[:-1] + ", normalize: {const: fuzzy}}", "BAD_CONST"),
    # L6
    "agent_sets_own_limit": (R, LIMIT, "limit: params.amount_minor,", "PROVENANCE"),
    "agent_sets_consumed": (R, "consumed: order.refunded_minor", "consumed: params.amount_minor",
                            "PROVENANCE"),
    "expected_from_proposal": (R, "{actual: approval.currency, expected: order.currency}",
                               "{actual: approval.currency, expected: params.currency}",
                               "PROVENANCE"),
    "at_from_proposal": (A, "at: change_request.verified_at", "at: params.city", "PROVENANCE"),
    "distinct_from_from_proposal": (R, "b: actor.id", "b: target_id", "PROVENANCE"),
    "belongs_to_from_proposal": (R, "parent: order.id", "parent: target_id", "PROVENANCE"),
    "current_from_proposal": (A, "{expires_at: change_request.expires_at",
                              "{expires_at: params.city", "PROVENANCE"),
    "permission_not_const": (R, "permission: {const: refund.issue}", "permission: order.status",
                             "CONST_REQUIRED"),
    # L7
    "missing_exists": (R, block("order_exists"), "", "MISSING_EXISTS"),
    # L8
    "unbound_param": (R, "  params.currency:           [order.currency]\n", "",
                      "UNBOUND_FIELD"),
    "unbound_ref": (R, "  evidence_refs.approval_id: [approval.id]\n", "", "UNBOUND_FIELD"),
    "unwitnessed_binding": (R, "[order.currency]", "[order.currency, approval.currency]",
                            "UNWITNESSED_BINDING"),
    "binding_to_unknown_field": (R, "bindings:\n", "bindings:\n  params.reason: [order.id]\n",
                                 "UNKNOWN_BINDING"),
    "binding_to_non_column": (R, "[order.currency]", "[order.colour]", "UNKNOWN_BINDING"),
    # L9
    "approval_not_consumed": (R, "consumes: approval", "", "CONSUME_REQUIRED"),
    "consumes_non_single_use": (R, "consumes: approval", "consumes: order", "BAD_CONSUMES"),
    "consumed_without_unused": (R, block("approval_unused"), "", "CONSUME_UNCHECKED"),
    "consumed_without_current": (R, block("approval_current"), "", "CONSUME_UNCHECKED"),
    "change_request_not_consumed": (A, "consumes: change_request", "", "CONSUME_REQUIRED"),
    # L10
    "approval_for_operation_removed": (R, block("approval_for_operation"), "",
                                       "APPROVAL_SCOPE"),
    "approval_scoped_to_other_op": (R, "{const: issue_refund}", "{const: reverse_refund}",
                                    "APPROVAL_SCOPE"),
    "approval_scope_normalized": (R, "expected: {const: issue_refund}}",
                                  "expected: {const: issue_refund}, normalize: {const: text}}",
                                  "APPROVAL_SCOPE"),
    # L11
    "read_contract_consumes": (R, "effect: write", "effect: read", "READ_CONSUMES"),
}


@pytest.mark.parametrize("case", sorted(MUTATIONS))
def test_each_rule_fires_on_a_single_change(case) -> None:
    base, old, new, expected = MUTATIONS[case]
    op = "issue_refund" if base is R else "update_customer_address"
    assert codes(base, op) == [], "the unmutated base must be clean"
    found = codes(mutate(base, old, new), None if expected == "UNKNOWN_OPERATION" else op)
    assert expected in found, found


def test_obligation_moved_before_the_exists_it_needs() -> None:
    assert "ORDER_BEFORE_EXISTS" in codes(move_to_top("actor_authorized"))
    assert "ORDER_BEFORE_EXISTS" in codes(move_to_top("approval_matches_order"))
    # approver is keyed from approval, so exists(approver) itself needs exists(approval) first
    assert "ORDER_BEFORE_EXISTS" in codes(move_to_top("approver_exists"))


def test_operation_must_match_the_file_name() -> None:
    assert codes(R, "update_customer_address") == ["OPERATION_FILE_MISMATCH"]


def test_all_issues_are_reported_not_only_the_first() -> None:
    text = mutate(R, LIMIT, "limit: params.amount_minor,")
    text = mutate(text, "consumes: approval", "")
    text = mutate(text, ORDER_LINE, "order:    {table: decisions, key: target_id}")
    found = set(codes(text))
    assert {"PROVENANCE", "CONSUME_REQUIRED", "AUDIT_TABLE"} <= found


def test_load_contract_text_raises_with_every_issue() -> None:
    text = mutate(R, "consumes: approval", "consumes: order")
    with pytest.raises(ContractError) as exc:
        load_contract_text(text, source="x.yaml", file_operation="issue_refund")
    assert {"BAD_CONSUMES", "CONSUME_REQUIRED"} <= {i.code for i in exc.value.issues}


# ─────────────────────────────── Hash and directory loading ───────────────────────────────


def test_contract_hash_ignores_line_endings_and_tracks_edits() -> None:
    c_lf = load(R, "issue_refund")
    c_crlf = load(R.replace("\n", "\r\n"), "issue_refund")
    assert c_lf.contract_hash == c_crlf.contract_hash == contract_hash(R)
    edited = load(R.replace("# ASEC contract", "# ASEC  contract", 1), "issue_refund")
    assert edited.contract_hash != c_lf.contract_hash


def test_directory_load_keeps_bad_contracts_out_of_service(tmp_path) -> None:
    (tmp_path / "issue_refund.yaml").write_text(mutate(R, LIMIT, "limit: params.amount_minor,"),
                                                encoding="utf-8")
    (tmp_path / "update_customer_address.yaml").write_text(A, encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not a contract", encoding="utf-8")
    loaded = load_contracts(tmp_path, registry=REGISTRY)
    assert set(loaded.contracts) == {"update_customer_address"}
    assert loaded.get("issue_refund") is None
    # The swapped limit is both a provenance error and leaves a binding unwitnessed.
    assert [i.code for i in loaded.errors["issue_refund"]] == ["PROVENANCE",
                                                               "UNWITNESSED_BINDING"]


def test_directory_load_reports_missing_and_unreadable_contracts(tmp_path) -> None:
    (tmp_path / "issue_refund.yaml").write_bytes(b"\xff\xfe not utf-8")
    loaded = load_contracts(tmp_path, registry=REGISTRY)
    assert loaded.contracts == {}
    assert [i.code for i in loaded.errors["issue_refund"]] == ["YAML_INVALID"]
    assert [i.code for i in loaded.errors["update_customer_address"]] == ["MISSING_CONTRACT"]


def test_file_for_an_unregistered_operation_is_rejected(tmp_path) -> None:
    (tmp_path / "update_customer_address.yaml").write_text(A, encoding="utf-8")
    loaded = load_contracts(tmp_path, registry={"issue_refund": REGISTRY["issue_refund"]})
    assert "UNKNOWN_OPERATION" in [i.code for i in loaded.errors["update_customer_address"]]
    assert [i.code for i in loaded.errors["issue_refund"]] == ["MISSING_CONTRACT"]
