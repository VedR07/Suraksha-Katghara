"""Trading Tier 0 reads: fixed, parameterized queries, run only after the router allowed the read.
The desk notes are text people wrote: they go into `ReadResult.untrusted`, never into the result."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from types import MappingProxyType

from anglers_guardrail.reads.tier0 import Reader, ids, rows
from anglers_guardrail.schemas.result import ReadResult

MAX_NOTES = 10
MAX_NOTE_BYTES = 256 * 1024


def lookup_desk_notes(conn: sqlite3.Connection, instrument_id: str) -> ReadResult:
    """Newest first."""
    instruments, _ = rows(conn, "SELECT id, symbol, currency, status FROM instruments"
                                " WHERE id = ?", instrument_id)
    found, more = rows(
        conn, "SELECT id, author, body, received_at FROM desk_notes WHERE instrument_id = ?"
              " ORDER BY received_at DESC, id DESC", instrument_id, MAX_NOTES)
    items: list[dict[str, object]] = []
    size = 0
    for row in found:
        item = {"source": "desk_notes", "id": row["id"], "author": row["author"],
                "received_at": row["received_at"], "text": row["body"]}
        size += len(json.dumps(item))
        if size > MAX_NOTE_BYTES:
            more = True
            break
        items.append(item)
    return ReadResult({"instrument": instruments[0], "truncated": more}, items,
                      {"instruments": ids(instruments), "desk_notes": ids(items)})


READERS: Mapping[str, Reader] = MappingProxyType({"lookup_desk_notes": lookup_desk_notes})
