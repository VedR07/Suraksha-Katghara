import pytest

from demo.money import format_inr, rupees_in
from demo.views import values_text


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


def test_every_minor_amount_in_a_json_value_is_formatted():
    value = {"amount_minor": 1_800_000, "rows": [{"total_minor": 18_000_000, "version": 2}],
             "currency": "INR"}
    assert rupees_in(value) == {"amount_minor": "₹18,000.00",
                                "rows": [{"total_minor": "₹1,80,000.00", "version": 2}],
                                "currency": "INR"}
    assert value["amount_minor"] == 1_800_000  # formatting only, the source is untouched


def test_obligation_amounts_are_formatted_from_the_stored_values():
    failed = {"predicate": "within_amount", "detail": "1,800,000 > 500,000", "operands": []}
    assert values_text(failed) == "₹18,000.00 > ₹5,000.00"
    passed = {"predicate": "within_amount", "detail": None,
              "operands": [["params.amount_minor", 500_000], ["remaining", 18_000_000]]}
    assert values_text(passed) == "params.amount_minor=₹5,000.00, remaining=₹1,80,000.00"


def test_other_predicates_keep_their_numbers():
    result = {"predicate": "equals", "detail": None, "operands": [["order.version", 100000]]}
    assert values_text(result) == "order.version=100000"
