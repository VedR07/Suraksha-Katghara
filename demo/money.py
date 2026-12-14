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

