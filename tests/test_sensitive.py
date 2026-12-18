"""Unit tests for sensitive-data masking (all synthetic values)."""

from __future__ import annotations

import pytest

from app.security.sensitive_data import mask_sensitive_data


def _kinds(text: str) -> set[str]:
    _, findings = mask_sensitive_data(text)
    return {finding.kind for finding in findings}


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("Contact student.test@example.com for notes.", "email"),
        ("Call +91 98765 43210 after class.", "phone_in"),
        ("Reach me at 9876543210 in the evening.", "phone_in"),
        ("Call +1 202 555 0147 for support.", "phone_intl"),
        ("Test Aadhaar format: 2345 6789 0123", "aadhaar_format"),
        ("PAN for the form: ABCDE1234F", "pan"),
        ("Test card: 4111 1111 1111 1111", "credit_card"),
        ("password = synthetic-pass-123", "labeled_secret"),
        ("api_key: synthetic-key-value", "labeled_secret"),
        ("Use sk-test-0000000000000000 in the lab.", "api_key"),
        ("Token ghp_000000000000000000000000000000000000 in config.", "api_key"),
        ("AWS key AKIA0000000000000000 in the sample.", "api_key"),
        ("JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart here.", "jwt"),
        ("Server at 192.168.1.50 responded.", "ipv4"),
        ("Open https://user:syntheticpass@example.com/admin", "url_credentials"),
    ],
)
def test_pattern_masked(text: str, kind: str) -> None:
    masked, findings = mask_sensitive_data(text)
    assert kind in {finding.kind for finding in findings}
    assert masked != text


def test_luhn_invalid_card_not_masked() -> None:
    masked, findings = mask_sensitive_data("Number 4111 1111 1111 1112 is not a real card.")
    assert "credit_card" not in {finding.kind for finding in findings}
    assert "4111" in masked


def test_raw_secret_never_in_masked_output() -> None:
    masked, _ = mask_sensitive_data("api_key = sk-test-0000000000000000 keep safe")
    assert "sk-test-0000000000000000" not in masked


def test_findings_carry_counts_only() -> None:
    _, findings = mask_sensitive_data("a@b-example.com and c@d-example.com")
    email = next(f for f in findings if f.kind == "email")
    assert email.count == 2
    assert set(email.to_dict().keys()) == {"kind", "count"}


def test_benign_text_unchanged() -> None:
    text = "Explain photosynthesis in simple words."
    masked, findings = mask_sensitive_data(text)
    assert masked == text
    assert findings == []
