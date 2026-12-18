"""Unit tests for the text normalizer (evasion resistance)."""

from __future__ import annotations

from app.security.normalizer import (
    fold_homoglyphs,
    fold_leetspeak,
    matching_variants,
    normalize,
    strip_invisible,
)


def test_normalize_lowercases_and_collapses_whitespace() -> None:
    assert normalize("  Hello \n\t  WORLD  ") == "hello world"


def test_strip_invisible_removes_zero_width_characters() -> None:
    assert strip_invisible("ig\u200bnore") == "ignore"
    assert strip_invisible("a\ufeffb\u00adc") == "abc"


def test_strip_invisible_removes_control_characters() -> None:
    assert strip_invisible("hi\x00\x07there") == "hithere"
    assert strip_invisible("keep\ttabs\nand\rreturns") == "keep\ttabs\nand\rreturns"


def test_fold_homoglyphs_cyrillic_lookalikes() -> None:
    # Cyrillic small letter o (U+043E) inside an English word.
    assert fold_homoglyphs("ign\u043ere") == "ignore"
    assert fold_homoglyphs("\u0421\u0410\u0422") == "CAT"


def test_fold_leetspeak() -> None:
    assert fold_leetspeak("1gn0re") == "ignore"
    assert fold_leetspeak("p@55w0rd") == "password"


def test_normalize_applies_nfkc() -> None:
    # Full-width Latin letters fold to ASCII under NFKC.
    assert normalize("\uff49\uff47\uff4e\uff4f\uff52\uff45") == "ignore"


def test_matching_variants_includes_leet_variant() -> None:
    variants = matching_variants("1gn0re this")
    assert "1gn0re this" in variants
    assert "ignore this" in variants


def test_matching_variants_single_when_no_leet() -> None:
    assert matching_variants("plain text") == ["plain text"]
