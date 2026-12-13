"""Address param bounds must equal the database CHECKs, so a proposal the schema accepts can
always be written, and one the database would refuse is rejected before evaluation."""

from __future__ import annotations

import sqlite3

import pytest
from contract_support import AddressParams

from helpers import TS

FIELDS = ["addr_line1", "addr_line2", "city", "region", "postal_code"]


def max_len(field: str) -> int:
    meta = AddressParams.model_fields[field].metadata
    return next(m.max_length for m in meta if getattr(m, "max_length", None) is not None)


def insert_crq(raw, crq_id: str, **values: str) -> None:
    row = {"new_addr_line1": "1 Road", "new_addr_line2": "", "new_city": "Pune",
           "new_region": "MH", "new_postal_code": "411001", "new_country": "IN", **values}
    raw.execute(
        "INSERT INTO change_requests (id, customer_id, new_addr_line1, new_addr_line2, new_city,"
        " new_region, new_postal_code, new_country, status, requested_at, expires_at) VALUES "
        "(?, 'CUS-4471', ?, ?, ?, ?, ?, ?, 'pending', ?, '2099-01-01T00:00:00Z')",
        (crq_id, row["new_addr_line1"], row["new_addr_line2"], row["new_city"],
         row["new_region"], row["new_postal_code"], row["new_country"], TS))


@pytest.mark.parametrize("field", FIELDS)
def test_model_max_length_equals_the_db_check(raw, field) -> None:
    n = max_len(field)
    base = {f: "a" for f in FIELDS} | {"addr_line2": "", "country": "IN"}
    AddressParams.model_validate(base | {field: "a" * n})
    with pytest.raises(ValueError):
        AddressParams.model_validate(base | {field: "a" * (n + 1)})
    insert_crq(raw, "CRQ-80001", **{f"new_{field}": "a" * n})
    with pytest.raises(sqlite3.IntegrityError, match="CHECK"):
        insert_crq(raw, "CRQ-80002", **{f"new_{field}": "a" * (n + 1)})
