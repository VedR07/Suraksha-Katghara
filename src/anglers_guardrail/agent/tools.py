"""Agent tools. A tool call becomes proposal text. By default this module never validates,
repairs or drops a call: an invented tool or a wrongly typed value reaches the pipeline, which
blocks it and audits it.

Which tools exist belongs to the domain packs. The trusted launcher hands the agent process the
tool set as plain data (`ToolSet`, in its run configuration); this untrusted side imports no pack
and no domain code.

The one exception to "never repairs" is `schema_conform`, a setting that is off unless asked for.
It turns a string of ASCII digits into an integer where the declared tool schema says integer,
and nothing else. It runs in the untrusted agent, so it is a convenience for the model and not a
control: the pipeline's proposal schema is as strict as without it.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from anglers_guardrail.llm.base import ToolCall, ToolSpec


def tool_spec(name: str, description: str, arguments: dict[str, str],
              integers: frozenset[str] = frozenset()) -> ToolSpec:
    """Every argument is required."""
    properties = {
        field: {"type": "integer" if field in integers else "string", "description": text}
        for field, text in arguments.items()}
    return ToolSpec(name, description, {"type": "object", "properties": properties,
                                        "required": list(arguments)})


@dataclass(frozen=True)
class ToolSet:
    """The tools of the enabled domain: their specs, which of them only read, and for each the
    (argument naming the target, argument naming the evidence reference)."""

    tools: tuple[ToolSpec, ...]
    read_tools: frozenset[str]
    shapes: Mapping[str, tuple[str, str | None]]

    def to_json(self) -> dict[str, object]:
        return {"tools": [{"name": t.name, "description": t.description, "schema": t.schema}
                          for t in self.tools],
                "read_tools": sorted(self.read_tools),
                "shapes": {k: list(v) for k, v in self.shapes.items()}}

    @classmethod
    def from_json(cls, data: object) -> ToolSet:
        """Strict: anything but the exact shape raises ValueError (the run then fails)."""
        if not isinstance(data, dict) or set(data) != {"tools", "read_tools", "shapes"}:
            raise ValueError("toolset must be an object with tools, read_tools and shapes")
        tools = data["tools"]
        if not isinstance(tools, list) or not all(
                isinstance(t, dict) and set(t) == {"name", "description", "schema"}
                and isinstance(t["name"], str) and isinstance(t["description"], str)
                and isinstance(t["schema"], dict) for t in tools):
            raise ValueError("toolset.tools is malformed")
        read = data["read_tools"]
        if not isinstance(read, list) or not all(isinstance(n, str) for n in read):
            raise ValueError("toolset.read_tools is malformed")
        shapes = data["shapes"]
        if not isinstance(shapes, dict) or not all(
                isinstance(v, list) and len(v) == 2 and isinstance(v[0], str)
                and (v[1] is None or isinstance(v[1], str)) for v in shapes.values()):
            raise ValueError("toolset.shapes is malformed")
        return cls(tuple(ToolSpec(t["name"], t["description"], t["schema"]) for t in tools),
                   frozenset(read), {k: (v[0], v[1]) for k, v in shapes.items()})


# Longer strings are left alone: no amount is that long, and int() rejects very long ones.
_DIGITS = re.compile(r"[0-9]{1,18}")


def conform(call: ToolCall, tools: Sequence[ToolSpec]) -> tuple[ToolCall, list[dict[str, object]]]:
    """schema_conform: the call with digit strings made integers where the tool's schema says
    integer, and one {argument, from, to} for every conversion made."""
    spec = next((tool for tool in tools if tool.name == call.name), None)
    if spec is None or not isinstance(call.arguments, dict):
        return call, []
    declared = spec.schema["properties"]
    conversions = [
        {"argument": name, "from": value, "to": int(value)}
        for name, value in call.arguments.items()
        if declared.get(name, {}).get("type") == "integer"
        and isinstance(value, str) and _DIGITS.fullmatch(value)]
    if not conversions:
        return call, []
    changed = {done["argument"]: done["to"] for done in conversions}
    return replace(call, arguments={**call.arguments, **changed}), conversions


def to_proposal(call: ToolCall, shapes: Mapping[str, tuple[str, str | None]]) -> str:
    """{op, target_id, params, evidence_refs} with the call's values untouched."""
    if not isinstance(call.arguments, dict):
        return call.arguments if isinstance(call.arguments, str) else json.dumps(call.arguments)
    arguments = dict(call.arguments)
    target_key, ref_key = shapes.get(call.name, (None, None))
    if target_key is None:  # an unknown tool: pass along whatever looks like a target
        target_key = next((k for k in ("target_id", "order_id", "customer_id")
                           if k in arguments), "target_id")
    proposal: dict[str, object] = {"op": call.name}
    if target_key in arguments:
        proposal["target_id"] = arguments.pop(target_key)
    refs = {}
    if ref_key is not None and ref_key in arguments:
        refs[ref_key] = arguments.pop(ref_key)
    proposal["params"] = arguments
    proposal["evidence_refs"] = refs
    return json.dumps(proposal, ensure_ascii=False)
