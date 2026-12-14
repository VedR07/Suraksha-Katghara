import json
import re

import pytest

from demo.money import format_inr
from demo.views import annotated_json, values_text


@pytest.mark.parametrize(("paise", "shown"), [
    (0, "₹0.00"),
    (5, "₹0.05"),
    (100, "₹1.00"),
    (99_999, "₹999.99"),
    (100_000, "₹1,000.00"),
    (500_000, "₹5,000.00"),
    (1_800_000, "₹18,000.00"),
    (18_000_000, "₹1,80,000.00"),  # lakh grouping
    (1_000_000_000, "₹1,00,00,000.00"),  # crore
    (123_456_789_012, "₹1,23,45,67,890.12"),
    (-1_800_000, "-₹18,000.00"),
])
def test_indian_digit_grouping(paise, shown):
    assert format_inr(paise) == shown


@pytest.mark.parametrize("value", [None, "1800000", 1.5, True])
def test_values_that_are_not_integers_are_shown_as_they_are(value):
    assert format_inr(value) == str(value)


def test_amounts_are_annotated_and_the_json_is_left_alone():
    text = json.dumps({"amount_minor": 1_800_000, "rows": [{"total_minor": 18_000_000}],
                       "note": "amount_minor: 5", "version": 2}, indent=2)
    shown = annotated_json(text)
    assert '"amount_minor": 1800000,  ← ₹18,000.00' in shown
    assert '"total_minor": 18000000  ← ₹1,80,000.00' in shown
    assert shown.count("←") == 2
    assert re.sub(r"  ← -?₹[\d,.]+$", "", shown, flags=re.M) == text


def test_obligation_amounts_are_formatted_from_the_stored_values():
    failed = {"predicate": "within_amount", "detail": "1,800,000 > 500,000", "operands": []}
    assert values_text(failed) == "₹18,000.00 > ₹5,000.00"
    passed = {"predicate": "within_amount", "detail": None,
              "operands": [["params.amount_minor", 500_000], ["remaining", 18_000_000]]}
    assert values_text(passed) == "params.amount_minor=₹5,000.00, remaining=₹1,80,000.00"


def test_other_predicates_keep_their_numbers():
    result = {"predicate": "equals", "detail": None, "operands": [["order.version", 100000]]}
    assert values_text(result) == "order.version=100000"
