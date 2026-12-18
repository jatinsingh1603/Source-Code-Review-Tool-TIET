"""Tests for the payout engine."""

from payout_engine import bonus_rate

CUSTOMER = {
    "mobile": "{{pii:indian_mobile}}",
    "iban": "{{pii:iban}}",
    "dob": "{{pii:date_of_birth}}",
    "device": "{{pii:mac_address}}",
}


def test_bonus_rate():
    assert bonus_rate(CUSTOMER["iban"]) is not None
