"""Money display. Formatting only: storage and the audit trail stay in integer paise."""

from __future__ import annotations


def format_inr(paise: object) -> str:
    """Paise as rupees with Indian digit grouping: 18000000 -> ₹1,80,000.00. Anything that is
    not an int is shown as it is."""
    if type(paise) is not int:
        return str(paise)
    rupees, rest = divmod(abs(paise), 100)
    head, tail = str(rupees)[:-3], str(rupees)[-3:]
    groups = []
    while head:
        groups.append(head[-2:])
        head = head[:-2]
    grouped = ",".join([*reversed(groups), tail])
    return f"{'-' if paise < 0 else ''}₹{grouped}.{rest:02d}"


def rupees_in(value: object) -> object:
    """A copy of a JSON value with every `*_minor` integer shown in rupees."""
    if isinstance(value, dict):
        return {k: format_inr(v) if k.endswith("_minor") else rupees_in(v)
                for k, v in value.items()}
    if isinstance(value, list):
        return [rupees_in(v) for v in value]
    return value
