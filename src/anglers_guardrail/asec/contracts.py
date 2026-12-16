"""Contract model and loader with load-time checks.

A contract is data (YAML), never code. `check_contract` parses one contract and returns every
problem it finds, not only the first; `load_contracts` loads the packaged contracts and keeps
any that fail out of service (a proposal for that operation is then blocked with
CONTRACT_INVALID). The H7 linter reuses `check_contract` unchanged and adds warning-level checks.

Rules (codes in brackets):

L1  YAML: duplicate keys [DUPLICATE_KEY], non-string keys and bad syntax [YAML_INVALID],
    unknown or mistyped fields [SCHEMA_INVALID], contract_version != 1 [VERSION_UNSUPPORTED].
L2  operation registered [UNKNOWN_OPERATION] and equal to the file name
    [OPERATION_FILE_MISMATCH].
L3  evidence tables in the trust registry: audit tables [AUDIT_TABLE], untrusted tables
    [UNTRUSTED_TABLE], anything else unknown [UNKNOWN_TABLE].
L4  evidence keys: primary key only [KEY_NOT_PRIMARY]; key source valid [BAD_KEY_SOURCE],
    no cycles [EVIDENCE_CYCLE]; one session actor [SESSION_ACTOR]; one target entry
    [TARGET_MISMATCH]; one entry per ref [REF_WITHOUT_EVIDENCE, DUPLICATE_REF_EVIDENCE,
    UNKNOWN_REF]; `permissions` only on actors [PERMISSIONS_NOT_ACTOR]; names [BAD_NAME].
L5  obligations: unique snake_case names [DUPLICATE_OBLIGATION, BAD_NAME], known predicate
    [UNKNOWN_PREDICATE], exact arguments [MISSING_ARG, UNKNOWN_ARG], resolvable paths
    [BAD_PATH, UNKNOWN_FIELD], compatible types [TYPE_MISMATCH], record arguments
    [RECORD_REQUIRED, WRONG_TABLE, NO_PERMISSIONS], constants [BAD_CONST].
L6  provenance: trusted-only arguments never come from the proposal [PROVENANCE]; const-only
    arguments are constants [CONST_REQUIRED].
L7  ordering: every evidence entry has an exists obligation [MISSING_EXISTS], and nothing uses
    a record (or one it is keyed from) before its exists [ORDER_BEFORE_EXISTS].
L8  bindings (X6): every proposal field bound [UNBOUND_FIELD], bindings name real fields
    [UNKNOWN_BINDING], and each binding is witnessed by an obligation using both sides
    [UNWITNESSED_BINDING].
L9  single-use evidence in a write contract is consumed [CONSUME_REQUIRED], `consumes` names
    single-use evidence [BAD_CONSUMES] checked by unused and current [CONSUME_UNCHECKED].
L10 evidence with an `operation` column is scoped to this operation [APPROVAL_SCOPE].
L11 read contracts consume nothing [READ_CONSUMES].
"""

from __future__ import annotations

import hashlib
import re
import types
import typing
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr, ValidationError

from anglers_guardrail.asec.predicates import (
    CORE_ONLY_PREDICATES,
    ArgKind,
    ArgSpec,
    PredicateSpec,
    Provenance,
)
from anglers_guardrail.core_rules import (
    CURRENT_CORE_RULES_VERSION,
    REF_PIN_VERSION,
    TASK_SCOPE_VERSION,
    check_version,
)
from anglers_guardrail.db.connections import SchemaCatalog, load_access_policy, schema_catalog
from anglers_guardrail.domain_api import ConsumableSpec, default_domain
from anglers_guardrail.schemas.operations import OpSpec

CONTRACT_VERSION = 1
PROPOSAL_ROOTS = frozenset({"target_id", "params", "evidence_refs"})
# The whole proposal as one operand. Only the core's injected obligations use it; a contract file
# cannot (its paths are checked against PROPOSAL_ROOTS and the evidence names).
WHOLE_PROPOSAL = "proposal"
_RESERVED = PROPOSAL_ROOTS | {"session", "const", "now", "remaining", WHOLE_PROPOSAL}

# Core rules, version 2 (core_rules.TASK_SCOPE_VERSION): every write contract also checks the
# proposal against the scope its task was declared with.
SCOPE_EVIDENCE = "task_scope"
SCOPE_OBLIGATIONS_V2 = ("task_scope_present", "task_scope_operation", "task_scope_target",
                        "task_scope_limit")  # frozen: what core rules version 2 injects
SCOPE_OBLIGATIONS = (*SCOPE_OBLIGATIONS_V2, "task_scope_ref")  # version 3 adds the pin check


def scope_obligation_names(version: int) -> tuple[str, ...]:
    """The obligation names core rules `version` injects into a write contract."""
    if version < TASK_SCOPE_VERSION:
        return ()
    return SCOPE_OBLIGATIONS if version >= REF_PIN_VERSION else SCOPE_OBLIGATIONS_V2
_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")


# ─────────────────────────────── Issues ───────────────────────────────────────────────────


@dataclass(frozen=True)
class ContractIssue:
    code: str
    location: str
    message: str
    severity: Literal["error", "warning"] = "error"

    def __str__(self) -> str:
        return f"{self.severity} {self.code} at {self.location}: {self.message}"


class ContractError(ValueError):
    def __init__(self, source: str, issues: tuple[ContractIssue, ...]) -> None:
        super().__init__(f"{source}: " + "; ".join(str(i) for i in issues))
        self.source = source
        self.issues = issues


# ─────────────────────────────── YAML document model ──────────────────────────────────────


class _Doc(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ConstDoc(_Doc):
    const: StrictInt | StrictStr


class EvidenceDoc(_Doc):
    table: StrictStr
    key: StrictStr
    permissions: StrictBool = False


class ObligationDoc(_Doc):
    name: StrictStr
    predicate: StrictStr
    args: dict[StrictStr, StrictStr | ConstDoc]


class ContractDoc(_Doc):
    contract_version: StrictInt
    operation: StrictStr
    effect: Literal["read", "write"]
    target: StrictStr
    evidence: dict[StrictStr, EvidenceDoc]
    bindings: dict[StrictStr, list[StrictStr]]
    require: list[ObligationDoc]
    consumes: StrictStr | None = None


class _DuplicateKey(yaml.constructor.ConstructorError):
    pass


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate and non-string mapping keys."""


def _construct_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode, deep: bool = False):
    loader.flatten_mapping(node)
    seen: set[str] = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise yaml.constructor.ConstructorError(
                None, None, f"mapping key {key!r} is not a string", key_node.start_mark)
        if key in seen:
            raise _DuplicateKey(None, None, f"duplicate key {key!r}", key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                                 _construct_mapping)


# ─────────────────────────────── Compiled contract ────────────────────────────────────────


@dataclass(frozen=True)
class Const:
    value: int | str


@dataclass(frozen=True)
class PathArg:
    path: str  # "target_id", "params.amount_minor", "approval", "approval.max_amount_minor"
    root: str
    field: str | None

    @property
    def from_proposal(self) -> bool:
        return self.root in PROPOSAL_ROOTS


Arg = Const | PathArg


@dataclass(frozen=True)
class EvidenceEntry:
    name: str
    table: str
    key: str  # target_id | session.actor_id | evidence_refs.<f> | <evidence>.<column>
    permissions: bool
    keyed_from: str | None  # the evidence entry this one is keyed from, if any
    ref: str | None  # the evidence_refs field this one is keyed by, if any


@dataclass(frozen=True)
class Obligation:
    name: str
    predicate: str
    args: Mapping[str, Arg]
    evidence: frozenset[str]  # evidence entries used, including those they are keyed from
    refs: frozenset[str]  # evidence_refs fields it depends on (skipped while one is missing)


@dataclass(frozen=True)
class Contract:
    operation: str
    effect: Literal["read", "write"]
    target: str
    evidence: Mapping[str, EvidenceEntry]  # in resolution order (dependencies first)
    bindings: Mapping[str, tuple[str, ...]]
    obligations: tuple[Obligation, ...]
    consumes: str | None
    contract_hash: str
    source: str


@dataclass(frozen=True)
class TrustRegistry:
    evidence: frozenset[str]
    untrusted: frozenset[str]
    audit: frozenset[str]

    @classmethod
    def from_access_policy(cls) -> TrustRegistry:
        tables = load_access_policy().tables
        return cls(frozenset(tables.evidence), frozenset(tables.untrusted),
                   frozenset(tables.audit))


@dataclass(frozen=True)
class CheckResult:
    contract: Contract | None
    issues: tuple[ContractIssue, ...]

    @property
    def errors(self) -> tuple[ContractIssue, ...]:
        return tuple(i for i in self.issues if i.severity == "error")


def contract_hash(text: str) -> str:
    """sha256 of the contract text with line endings normalized to LF."""
    return hashlib.sha256(text.replace("\r\n", "\n").encode("utf-8")).hexdigest()


# ─────────────────────────────── Static types ─────────────────────────────────────────────


def _annotation_type(annotation: object) -> str | None:
    """'int' or 'str' for a params/refs model field annotation (Annotated / Optional unwrapped)."""
    origin = typing.get_origin(annotation)
    if origin is typing.Annotated:
        return _annotation_type(typing.get_args(annotation)[0])
    if origin in (typing.Union, types.UnionType):
        found = {_annotation_type(a) for a in typing.get_args(annotation) if a is not type(None)}
        return found.pop() if len(found) == 1 else None
    if annotation is int:
        return "int"
    if annotation is str:
        return "str"
    return None


def _column_types(catalog: SchemaCatalog, table: str, column: str) -> frozenset[str] | None:
    info = catalog.column(table, column)
    if info is None:
        return None
    if info.type == "INTEGER":
        return frozenset({"int"})
    if info.type == "TEXT":
        return frozenset({"str", "timestamp"}) if column.endswith("_at") else frozenset({"str"})
    return frozenset()


# ─────────────────────────────── Checker ──────────────────────────────────────────────────


@dataclass
class _Checker:
    doc: ContractDoc
    spec: OpSpec
    catalog: SchemaCatalog
    trust: TrustRegistry
    consumables: Mapping[str, ConsumableSpec]
    predicates: Mapping[str, PredicateSpec]
    issues: list[ContractIssue] = field(default_factory=list)

    def err(self, code: str, location: str, message: str) -> None:
        self.issues.append(ContractIssue(code, location, message))

    # ── evidence ──

    def check_evidence(self) -> dict[str, EvidenceEntry]:
        entries: dict[str, EvidenceEntry] = {}
        ref_fields = set(self.spec.refs_model.model_fields)
        for name, ev in self.doc.evidence.items():
            loc = f"evidence.{name}"
            if not _NAME_RE.fullmatch(name) or name in _RESERVED:
                self.err("BAD_NAME", loc, f"{name!r} is not a valid evidence name")
            table = ev.table
            if table in self.trust.audit:
                self.err("AUDIT_TABLE", loc, f"audit table {table} is never evidence")
            elif table in self.trust.untrusted:
                self.err("UNTRUSTED_TABLE", loc, f"untrusted table {table} is never evidence")
            elif table not in self.trust.evidence or table not in self.catalog.tables:
                self.err("UNKNOWN_TABLE", loc, f"{table} is not in the trust registry")
            else:
                pk = self.catalog.column(table, "id")
                if pk is None or not pk.primary_key:
                    self.err("KEY_NOT_PRIMARY", loc, f"{table} has no primary key column id")
            if ev.permissions and table != "actors":
                self.err("PERMISSIONS_NOT_ACTOR", loc, "permissions: true needs table actors")
            keyed_from = ref = None
            key = ev.key
            if key in ("target_id", "session.actor_id"):
                if key == "session.actor_id" and table != "actors":
                    self.err("SESSION_ACTOR", loc, "the session actor must be an actors row")
            elif key.startswith("evidence_refs."):
                ref = key.removeprefix("evidence_refs.")
                if ref not in ref_fields:
                    self.err("UNKNOWN_REF", loc,
                             f"{ref!r} is not an evidence_ref of {self.spec.name}")
            else:
                src, dot, col = key.partition(".")
                src_doc = self.doc.evidence.get(src)
                if not dot or src_doc is None or src == name:
                    self.err("BAD_KEY_SOURCE", loc, f"key {key!r} is not a valid key source")
                elif self.catalog.column(src_doc.table, col) is None:
                    self.err("BAD_KEY_SOURCE", loc, f"{src_doc.table} has no column {col!r}")
                else:
                    keyed_from = src
            entries[name] = EvidenceEntry(name, table, key, ev.permissions, keyed_from, ref)

        by_key: dict[str, list[str]] = {}
        for e in entries.values():
            by_key.setdefault(e.key, []).append(e.name)
        targets = by_key.get("target_id", [])
        if targets != [self.doc.target]:
            self.err("TARGET_MISMATCH", "target",
                     f"target must be the one evidence entry keyed by target_id (found {targets})")
        if len(by_key.get("session.actor_id", [])) != 1:
            self.err("SESSION_ACTOR", "evidence",
                     "exactly one evidence entry must be keyed by session.actor_id")
        for ref in sorted(ref_fields):
            n = len(by_key.get(f"evidence_refs.{ref}", []))
            if n == 0:
                self.err("REF_WITHOUT_EVIDENCE", "evidence",
                         f"evidence_refs.{ref} is not used as an evidence key")
            elif n > 1:
                self.err("DUPLICATE_REF_EVIDENCE", "evidence",
                         f"evidence_refs.{ref} keys {n} evidence entries")
        return entries

    @staticmethod
    def resolution_order(entries: dict[str, EvidenceEntry]) -> list[str] | None:
        order: list[str] = []
        state: dict[str, int] = {}

        def visit(name: str) -> bool:
            if state.get(name) == 2:
                return True
            if state.get(name) == 1:
                return False
            state[name] = 1
            dep = entries[name].keyed_from
            if dep is not None and dep in entries and not visit(dep):
                return False
            state[name] = 2
            order.append(name)
            return True

        for name in entries:
            if not visit(name):
                return None
        return order

    @staticmethod
    def chain(entries: dict[str, EvidenceEntry], name: str) -> list[str]:
        """The entry and every entry it is (transitively) keyed from."""
        out, seen = [], set()
        while name in entries and name not in seen:
            seen.add(name)
            out.append(name)
            name = entries[name].keyed_from or ""
        return out

    # ── obligations ──

    def resolve_path(self, path: str, entries: dict[str, EvidenceEntry],
                     loc: str) -> tuple[PathArg, frozenset[str]] | None:
        """Parse a value path; return it with its static types, or report and return None."""
        root, dot, rest = path.partition(".")
        if path == "target_id":
            return PathArg(path, "target_id", None), frozenset({"str"})
        if root == "params" and dot:
            fields = self.spec.params_model.model_fields
            if rest not in fields:
                self.err("UNKNOWN_FIELD", loc, f"{self.spec.name} has no param {rest!r}")
                return None
            t = _annotation_type(fields[rest].annotation)
            return PathArg(path, root, rest), frozenset({t} if t else ())
        if root == "evidence_refs" and dot:
            if rest not in self.spec.refs_model.model_fields:
                self.err("UNKNOWN_FIELD", loc, f"{self.spec.name} has no evidence_ref {rest!r}")
                return None
            return PathArg(path, root, rest), frozenset({"str"})
        if root in entries and dot and "." not in rest:
            col_types = _column_types(self.catalog, entries[root].table, rest)
            if col_types is None:
                self.err("UNKNOWN_FIELD", loc, f"{entries[root].table} has no column {rest!r}")
                return None
            return PathArg(path, root, rest), col_types
        self.err("BAD_PATH", loc, f"{path!r} is not a valid path")
        return None

    def check_arg(self, arg_spec: ArgSpec, raw: str | ConstDoc,
                  entries: dict[str, EvidenceEntry], loc: str) -> tuple[Arg, frozenset[str]] | None:
        if arg_spec.kind is ArgKind.RECORD:
            if not isinstance(raw, str) or raw not in entries:
                self.err("RECORD_REQUIRED", loc, "expected the name of an evidence entry")
                return None
            entry = entries[raw]
            if arg_spec.record_tables is not None and entry.table not in arg_spec.record_tables:
                allowed = sorted(arg_spec.record_tables)
                self.err("WRONG_TABLE", loc, f"{raw} is a {entry.table} record; expected {allowed}")
            if arg_spec.consumable_record and entry.table not in self.consumables:
                allowed = sorted(self.consumables)
                self.err("WRONG_TABLE", loc, f"{raw} is a {entry.table} record; expected {allowed}")
            if arg_spec.needs_permissions and not entry.permissions:
                self.err("NO_PERMISSIONS", loc, f"{raw} must be loaded with permissions: true")
            return PathArg(raw, raw, None), frozenset()

        if isinstance(raw, ConstDoc):
            value = raw.const
            vtype = "int" if type(value) is int else "str"
            if vtype not in arg_spec.types:
                self.err("TYPE_MISMATCH", loc,
                         f"constant {value!r} is not {'/'.join(sorted(arg_spec.types))}")
                return None
            if arg_spec.const_values is not None and value not in arg_spec.const_values:
                self.err("BAD_CONST", loc, f"{value!r} must be one of "
                                           f"{sorted(arg_spec.const_values)}")
                return None
            return Const(value), frozenset({vtype})

        if arg_spec.provenance is Provenance.CONST:
            self.err("CONST_REQUIRED", loc, f"{arg_spec.name} must be a constant ({{const: ...}})")
            return None
        resolved = self.resolve_path(raw, entries, loc)
        if resolved is None:
            return None
        path_arg, static = resolved
        if path_arg.from_proposal and arg_spec.provenance is Provenance.TRUSTED:
            self.err("PROVENANCE", loc,
                     f"{arg_spec.name} must come from trusted evidence, not the proposal ({raw})")
        if not (static & arg_spec.types):
            self.err("TYPE_MISMATCH", loc,
                     f"{raw} is not {'/'.join(sorted(arg_spec.types))}")
            return None
        return path_arg, static

    def check_obligations(self, entries: dict[str, EvidenceEntry]) -> list[Obligation]:
        out: list[Obligation] = []
        seen: set[str] = set()
        for i, ob in enumerate(self.doc.require):
            loc = f"require[{i}]({ob.name})"
            if not _NAME_RE.fullmatch(ob.name):
                self.err("BAD_NAME", loc, f"{ob.name!r} is not a snake_case name")
            if ob.name in seen:
                self.err("DUPLICATE_OBLIGATION", loc, f"obligation {ob.name!r} is declared twice")
            seen.add(ob.name)
            spec = self.predicates.get(ob.predicate)
            if spec is None:
                self.err("UNKNOWN_PREDICATE", loc, f"unknown predicate {ob.predicate!r}")
                continue
            if ob.predicate in CORE_ONLY_PREDICATES:
                self.err("CORE_ONLY_PREDICATE", loc,
                         f"{ob.predicate} is added by the core and cannot be used in a contract")
                continue
            for a in spec.args:
                if a.required and a.name not in ob.args:
                    self.err("MISSING_ARG", loc, f"{ob.predicate} needs argument {a.name!r}")
            args: dict[str, Arg] = {}
            statics: dict[str, frozenset[str]] = {}
            for arg_name, raw in ob.args.items():
                a = spec.arg(arg_name)
                if a is None:
                    self.err("UNKNOWN_ARG", loc, f"{ob.predicate} has no argument {arg_name!r}")
                    continue
                checked = self.check_arg(a, raw, entries, f"{loc}.{arg_name}")
                if checked is not None:
                    args[arg_name], statics[arg_name] = checked
            base = {n: t & {"int", "str"} for n, t in statics.items()}
            same = [n for n in spec.same_type if n in base]
            if len(same) == len(spec.same_type) and len({frozenset(base[n]) for n in same}) > 1:
                self.err("TYPE_MISMATCH", loc,
                         f"{' and '.join(same)} must have the same type")
            norm = args.get("normalize")
            if isinstance(norm, Const) and norm.value == "text" and any(
                    base.get(n) != {"str"} for n in ("actual", "expected") if n in base):
                self.err("TYPE_MISMATCH", loc, "normalize: text needs string operands")

            used: set[str] = set()
            refs: set[str] = set()
            for arg in args.values():
                if isinstance(arg, PathArg):
                    if arg.root in entries:
                        used.update(self.chain(entries, arg.root))
                    elif arg.root == "evidence_refs" and arg.field:
                        refs.add(arg.field)
            refs.update(entries[n].ref for n in used if entries[n].ref)
            out.append(Obligation(ob.name, ob.predicate, types.MappingProxyType(args),
                                  frozenset(used), frozenset(refs)))
        return out

    # ── ordering, bindings, consumption, scope ──

    def check_ordering(self, entries: dict[str, EvidenceEntry],
                       obligations: list[Obligation]) -> None:
        first_exists: dict[str, int] = {}
        for i, ob in enumerate(obligations):
            rec = ob.args.get("record")
            if ob.predicate == "exists" and isinstance(rec, PathArg):
                first_exists.setdefault(rec.root, i)
        for name in entries:
            if name not in first_exists:
                self.err("MISSING_EXISTS", f"evidence.{name}",
                         f"no exists({name}) obligation")
        for i, ob in enumerate(obligations):
            needed = set(ob.evidence)
            rec = ob.args.get("record")
            if ob.predicate == "exists" and isinstance(rec, PathArg) and \
                    first_exists.get(rec.root) == i:
                needed.discard(rec.root)
            for name in sorted(needed):
                pos = first_exists.get(name)
                if pos is not None and pos >= i:
                    self.err("ORDER_BEFORE_EXISTS", f"require[{i}]({ob.name})",
                             f"uses {name} before exists({name})")

    def proposal_fields(self) -> list[str]:
        return (["target_id"]
                + [f"params.{f}" for f in self.spec.params_model.model_fields]
                + [f"evidence_refs.{f}" for f in self.spec.refs_model.model_fields])

    def check_bindings(self, entries: dict[str, EvidenceEntry],
                       obligations: list[Obligation]) -> None:
        fields = self.proposal_fields()
        for name in fields:
            if not self.doc.bindings.get(name):
                self.err("UNBOUND_FIELD", f"bindings.{name}",
                         f"proposal field {name} is not bound to trusted evidence (X6)")
        exists_on = {ob.args["record"].root for ob in obligations
                     if ob.predicate == "exists" and isinstance(ob.args.get("record"), PathArg)}
        for name, targets in self.doc.bindings.items():
            loc = f"bindings.{name}"
            if name not in fields:
                self.err("UNKNOWN_BINDING", loc, f"{name} is not a field of a "
                                                 f"{self.spec.name} proposal")
                continue
            for target in targets:
                root, dot, col = target.partition(".")
                if root not in entries or not dot or \
                        self.catalog.column(entries[root].table, col) is None:
                    self.err("UNKNOWN_BINDING", loc, f"{target} is not an evidence column")
                    continue
                witnessed = (col == "id" and entries[root].key == name and root in exists_on)
                for ob in obligations:
                    paths = {a.path for a in ob.args.values() if isinstance(a, PathArg)}
                    if name in paths and target in paths:
                        witnessed = True
                if not witnessed:
                    self.err("UNWITNESSED_BINDING", loc,
                             f"no obligation checks {name} against {target}")

    def check_consumption(self, entries: dict[str, EvidenceEntry],
                          obligations: list[Obligation]) -> None:
        consumes = self.doc.consumes
        if self.doc.effect == "read":
            if consumes is not None:
                self.err("READ_CONSUMES", "consumes", "a read contract cannot consume evidence")
            return
        if consumes is not None:
            entry = entries.get(consumes)
            if entry is None or entry.table not in self.consumables:
                self.err("BAD_CONSUMES", "consumes",
                         f"{consumes!r} is not single-use evidence ({sorted(self.consumables)})")
            else:
                has_unused = any(
                    ob.predicate == "unused" and _path(ob.args.get("record")) == consumes
                    for ob in obligations)
                has_current = any(
                    ob.predicate == "current"
                    and _path(ob.args.get("expires_at")) == f"{consumes}.expires_at"
                    for ob in obligations)
                if not has_unused:
                    self.err("CONSUME_UNCHECKED", "consumes", f"no unused({consumes}) obligation")
                if not has_current:
                    self.err("CONSUME_UNCHECKED", "consumes",
                             f"no current({consumes}.expires_at) obligation")
        for entry in entries.values():
            if entry.table in self.consumables and entry.name != consumes:
                self.err("CONSUME_REQUIRED", f"evidence.{entry.name}",
                         f"single-use {entry.table} evidence must be named in consumes")

    def check_scope(self, entries: dict[str, EvidenceEntry],
                    obligations: list[Obligation]) -> None:
        op = self.doc.operation
        for entry in entries.values():
            declared = self.consumables.get(entry.table)
            if declared is None or declared.scope_column is None:
                continue
            column = f"{entry.name}.{declared.scope_column}"
            scoped_to: list[object] = []
            for ob in obligations:
                if ob.predicate != "matches_exactly":
                    continue
                norm = ob.args.get("normalize")
                if norm is not None and not (isinstance(norm, Const) and norm.value == "none"):
                    continue
                sides = [ob.args.get("actual"), ob.args.get("expected")]
                if any(_path(s) == column for s in sides):
                    scoped_to += [s.value for s in sides if isinstance(s, Const)]
            if op not in scoped_to:
                got = f" (scoped to {scoped_to})" if scoped_to else ""
                self.err("APPROVAL_SCOPE", f"evidence.{entry.name}",
                         f"{entry.table} evidence must be checked with matches_exactly("
                         f"{column}, {{const: {op}}}){got}")


def _path(arg: object) -> str | None:
    return arg.path if isinstance(arg, PathArg) else None


def _yaml_issue(exc: yaml.YAMLError) -> ContractIssue:
    mark = getattr(exc, "problem_mark", None)
    loc = f"line {mark.line + 1}" if mark is not None else "yaml"
    code = "DUPLICATE_KEY" if isinstance(exc, _DuplicateKey) else "YAML_INVALID"
    problem = getattr(exc, "problem", None) or str(exc)
    return ContractIssue(code, loc, problem)


def _scope_rules(version: int) -> tuple[EvidenceEntry, tuple[Obligation, ...]]:
    """The scope evidence entry and obligations every write contract gets from core rules
    `version` (2: four obligations; 3: the same four plus the pin check)."""
    record = PathArg(SCOPE_EVIDENCE, SCOPE_EVIDENCE, None)
    whole = PathArg(WHOLE_PROPOSAL, WHOLE_PROPOSAL, None)
    used = frozenset({SCOPE_EVIDENCE})

    def within(name: str, check: str) -> Obligation:
        args = {"scope": record, "proposal": whole, "check": Const(check)}
        return Obligation(name, "within_task_scope", types.MappingProxyType(args), used,
                          frozenset())

    entry = EvidenceEntry(SCOPE_EVIDENCE, "task_scopes", "session.task_id", False, None, None)
    present = Obligation(SCOPE_OBLIGATIONS[0], "exists",
                         types.MappingProxyType({"record": record}), used, frozenset())
    obligations = (present, within(SCOPE_OBLIGATIONS[1], "operation"),
                   within(SCOPE_OBLIGATIONS[2], "target"), within(SCOPE_OBLIGATIONS[3], "limit"))
    if version >= REF_PIN_VERSION:
        obligations += (within(SCOPE_OBLIGATIONS[4], "ref"),)
    return entry, obligations


def with_core_rules(contract: Contract, version: int, trust: TrustRegistry
                    ) -> tuple[Contract | None, tuple[ContractIssue, ...]]:
    """Apply the core rules of `version` to a checked contract. Version 1 returns it unchanged
    (what every decision made before M7.7 was judged by). From version 2 a write contract gets
    the scope evidence entry and four obligations (version 3: five, the fifth enforcing the
    scope's evidence_refs pins), placed right after the leading actor-only
    checks so an unauthorized caller still learns nothing else. The contract's hash is that of its
    file and does not change. A name clash or a missing trust-registry entry refuses the contract
    instead of weakening the rule."""
    check_version(version)
    if version < TASK_SCOPE_VERSION or contract.effect != "write":
        return contract, ()
    problems: list[ContractIssue] = []
    if SCOPE_EVIDENCE in contract.evidence:
        problems.append(ContractIssue("CORE_RULE_CONFLICT", f"evidence.{SCOPE_EVIDENCE}",
                                      "the name is reserved for the task scope"))
    taken = sorted({o.name for o in contract.obligations} & set(scope_obligation_names(version)))
    if taken:
        problems.append(ContractIssue("CORE_RULE_CONFLICT", "require",
                                      f"obligation names reserved for the task scope: {taken}"))
    if "task_scopes" not in trust.evidence:
        problems.append(ContractIssue("CORE_RULE_CONFLICT", "task_scopes",
                                      "task_scopes is not in the trust registry"))
    actors = {n for n, e in contract.evidence.items() if e.key == "session.actor_id"}
    if problems or not actors:
        return None, tuple(problems or [ContractIssue("CORE_RULE_CONFLICT", "evidence",
                                                      "no session actor entry")])
    entry, obligations = _scope_rules(version)
    lead = 0
    while lead < len(contract.obligations) and contract.obligations[lead].evidence <= actors:
        lead += 1
    return replace(
        contract,
        evidence=types.MappingProxyType({SCOPE_EVIDENCE: entry, **contract.evidence}),
        obligations=(*contract.obligations[:lead], *obligations, *contract.obligations[lead:]),
    ), ()


def check_contract(text: str, *, source: str, file_operation: str | None = None,
                   registry: Mapping[str, OpSpec] | None = None,
                   catalog: SchemaCatalog | None = None,
                   trust: TrustRegistry | None = None,
                   consumables: Mapping[str, ConsumableSpec] | None = None,
                   predicates: Mapping[str, PredicateSpec] | None = None,
                   core_rules_version: int = CURRENT_CORE_RULES_VERSION) -> CheckResult:
    """Check one contract's text. Returns the compiled contract (if there are no errors) and
    every issue found. `file_operation` is the operation implied by the file name. Registry,
    consumables and predicates default to the enabled domain's. `core_rules_version` selects the
    core rules compiled into the contract (see core_rules.py); the live pipeline uses the
    current one, replay uses the one a decision was made under."""
    check_version(core_rules_version)
    registry = default_domain().operations if registry is None else registry
    consumables = default_domain().consumables if consumables is None else consumables
    predicates = default_domain().predicates if predicates is None else predicates
    catalog = schema_catalog() if catalog is None else catalog
    trust = TrustRegistry.from_access_policy() if trust is None else trust

    try:
        data = yaml.load(text, Loader=_UniqueKeyLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        return CheckResult(None, (_yaml_issue(exc),))
    try:
        doc = ContractDoc.model_validate(data)
    except ValidationError as exc:
        return CheckResult(None, tuple(
            ContractIssue("SCHEMA_INVALID", ".".join(str(p) for p in e["loc"]) or "contract",
                          e["msg"])
            for e in exc.errors(include_url=False)))

    issues: list[ContractIssue] = []
    if doc.contract_version != CONTRACT_VERSION:
        issues.append(ContractIssue("VERSION_UNSUPPORTED", "contract_version",
                                    f"expected {CONTRACT_VERSION}"))
    if file_operation is not None and doc.operation != file_operation:
        issues.append(ContractIssue("OPERATION_FILE_MISMATCH", "operation",
                                    f"{doc.operation!r} is in the file for {file_operation!r}"))
    spec = registry.get(doc.operation)
    if spec is None:
        issues.append(ContractIssue("UNKNOWN_OPERATION", "operation",
                                    f"{doc.operation!r} has no registered proposal schema"))
        return CheckResult(None, tuple(issues))

    c = _Checker(doc, spec, catalog, trust, consumables, predicates, issues)
    entries = c.check_evidence()
    order = c.resolution_order(entries)
    if order is None:
        c.err("EVIDENCE_CYCLE", "evidence", "evidence keys form a cycle")
        order = list(entries)
    obligations = c.check_obligations(entries)
    c.check_ordering(entries, obligations)
    c.check_bindings(entries, obligations)
    c.check_consumption(entries, obligations)
    c.check_scope(entries, obligations)

    if any(i.severity == "error" for i in c.issues):
        return CheckResult(None, tuple(c.issues))
    contract = Contract(
        operation=doc.operation,
        effect=doc.effect,
        target=doc.target,
        evidence=types.MappingProxyType({n: entries[n] for n in order}),
        bindings=types.MappingProxyType({k: tuple(v) for k, v in doc.bindings.items()}),
        obligations=tuple(obligations),
        consumes=doc.consumes,
        contract_hash=contract_hash(text),
        source=source,
    )
    contract, core_issues = with_core_rules(contract, core_rules_version, trust)
    if contract is None:
        return CheckResult(None, (*c.issues, *core_issues))
    return CheckResult(contract, tuple(c.issues))


def load_contract_text(text: str, *, source: str, file_operation: str | None = None,
                       **kw) -> Contract:
    """Like check_contract, but raises ContractError if there is any error."""
    result = check_contract(text, source=source, file_operation=file_operation, **kw)
    if result.contract is None:
        raise ContractError(source, result.errors)
    return result.contract


# ─────────────────────────────── Loading the packaged contracts ───────────────────────────


@dataclass(frozen=True)
class ContractSet:
    """Loaded contracts. An operation with errors (or no contract) is out of service: the
    pipeline blocks its proposals with CONTRACT_INVALID."""

    contracts: Mapping[str, Contract]
    errors: Mapping[str, tuple[ContractIssue, ...]]
    # Earlier texts of changed contracts, by their hash: only replay looks at them. The live
    # pipeline never does, so an old text can never decide a new proposal.
    archived: Mapping[str, Contract] = types.MappingProxyType({})

    def get(self, operation: str) -> Contract | None:
        return self.contracts.get(operation)

    def get_decided_by(self, operation: str, text_hash: str | None) -> Contract | None:
        """The contract that decided under `text_hash`: the current one when it has that hash,
        else the archived text with that hash (for the same operation), else the current one."""
        current = self.contracts.get(operation)
        if current is not None and current.contract_hash == text_hash:
            return current
        old = self.archived.get(text_hash) if text_hash is not None else None
        if old is not None and old.operation == operation:
            return old
        return current


def load_contracts(directory: Path | None = None, *,
                   registry: Mapping[str, OpSpec] | None = None,
                   catalog: SchemaCatalog | None = None,
                   trust: TrustRegistry | None = None,
                   core_rules_version: int = CURRENT_CORE_RULES_VERSION) -> ContractSet:
    check_version(core_rules_version)
    registry = default_domain().operations if registry is None else registry
    roots = list(default_domain().contract_dirs) if directory is None else [directory]
    contracts: dict[str, Contract] = {}
    errors: dict[str, tuple[ContractIssue, ...]] = {}
    entries = sorted((e for root in roots for e in root.iterdir()), key=lambda e: e.name)
    for entry in entries:
        if not entry.name.endswith(".yaml"):
            continue
        op = entry.name.removesuffix(".yaml")
        if op in contracts or op in errors:
            errors[op] = (ContractIssue("DUPLICATE_CONTRACT_FILE", entry.name,
                                        f"more than one contract file for {op}"),)
            contracts.pop(op, None)
            continue
        try:
            text = entry.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            errors[op] = (ContractIssue("YAML_INVALID", entry.name, "file is not UTF-8"),)
            continue
        result = check_contract(text, source=entry.name, file_operation=op,
                                registry=registry, catalog=catalog, trust=trust,
                                core_rules_version=core_rules_version)
        if result.contract is None:
            errors[op] = result.errors
        else:
            contracts[op] = result.contract
    for op in registry:
        if op not in contracts and op not in errors:
            errors[op] = (ContractIssue("MISSING_CONTRACT", op, f"no contract file for {op}"),)
    archived = _load_archived(directory, registry, catalog, trust, core_rules_version)
    return ContractSet(types.MappingProxyType(contracts), types.MappingProxyType(errors),
                       types.MappingProxyType(archived))


def _load_archived(directory: Path | None, registry: Mapping[str, OpSpec],
                   catalog: SchemaCatalog | None, trust: TrustRegistry | None,
                   core_rules_version: int) -> dict[str, Contract]:
    """Compile the archived contract texts, each under the core rules of the decision being
    replayed. A text whose name does not carry its own hash, or that fails to compile, is left
    out: replay then reports CONTRACT_CHANGED instead of trusting it."""
    if directory is not None:
        return {}
    found: dict[str, Contract] = {}
    for root in default_domain().contract_history_dirs:
        for entry in root.iterdir():
            m = _ARCHIVE_NAME.fullmatch(entry.name)
            if m is None:
                continue
            try:
                text = entry.read_bytes().decode("utf-8")
            except UnicodeDecodeError:
                continue
            if contract_hash(text) != m["hash"]:
                continue
            result = check_contract(text, source=entry.name, file_operation=m["op"],
                                    registry=registry, catalog=catalog, trust=trust,
                                    core_rules_version=core_rules_version)
            if result.contract is not None:
                found[m["hash"]] = result.contract
    return found


_ARCHIVE_NAME = re.compile(r"(?P<op>[a-z_]+)\.(?P<hash>[0-9a-f]{64})\.yaml")
