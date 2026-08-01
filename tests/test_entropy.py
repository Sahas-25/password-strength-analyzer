"""Unit tests for password_analyzer.entropy."""

import math

import pytest

from password_analyzer.entropy import (
    calculate_entropy_bits,
    detect_character_composition,
)
from password_analyzer.models import CharacterComposition


def test_empty_password_has_zero_pool_and_entropy() -> None:
    """An empty password should have no character pool and 0 entropy."""
    composition = detect_character_composition("")

    assert composition.pool_size == 0
    assert calculate_entropy_bits("", composition) == 0.0


def test_lowercase_only_password_detected_correctly() -> None:
    """A lowercase-only password should only flag has_lowercase."""
    composition = detect_character_composition("abcdefgh")

    assert composition.has_lowercase is True
    assert composition.has_uppercase is False
    assert composition.has_digits is False
    assert composition.has_symbols is False
    assert composition.pool_size == 26


def test_all_character_classes_detected_correctly() -> None:
    """A password using all four classes should have an additive pool size."""
    composition = detect_character_composition("Abc123!@")

    assert composition.has_lowercase is True
    assert composition.has_uppercase is True
    assert composition.has_digits is True
    assert composition.has_symbols is True
    assert composition.pool_size == 26 + 26 + 10 + 32


def test_symbols_only_password_detected_correctly() -> None:
    """A symbols-only password should only flag has_symbols."""
    composition = detect_character_composition("!@#$%^&*")

    assert composition.has_symbols is True
    assert composition.has_lowercase is False
    assert composition.has_uppercase is False
    assert composition.has_digits is False


def test_entropy_formula_matches_expected_value() -> None:
    """Entropy should equal length * log2(pool_size) exactly."""
    composition = CharacterComposition(
        has_lowercase=True,
        has_uppercase=False,
        has_digits=False,
        has_symbols=False,
        pool_size=26,
    )
    password = "abcdefgh"  # length 8

    entropy = calculate_entropy_bits(password, composition)

    assert entropy == pytest.approx(8 * math.log2(26))


def test_longer_password_has_higher_entropy_than_shorter() -> None:
    """Increasing length with the same pool size should increase entropy."""
    composition = CharacterComposition(
        has_lowercase=True,
        has_uppercase=False,
        has_digits=False,
        has_symbols=False,
        pool_size=26,
    )

    short_entropy = calculate_entropy_bits("abc", composition)
    long_entropy = calculate_entropy_bits("abcdefghij", composition)

    assert long_entropy > short_entropy