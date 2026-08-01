"""Unit tests for password_analyzer.suggestions."""

from password_analyzer.models import CharacterComposition, PatternFinding
from password_analyzer.suggestions import generate_suggestions

_STRONG_COMPOSITION = CharacterComposition(
    has_lowercase=True,
    has_uppercase=True,
    has_digits=True,
    has_symbols=True,
    pool_size=94,
)
_LOWERCASE_ONLY_COMPOSITION = CharacterComposition(
    has_lowercase=True,
    has_uppercase=False,
    has_digits=False,
    has_symbols=False,
    pool_size=26,
)


def test_short_password_triggers_length_suggestion() -> None:
    """A password under the recommended length should be flagged."""
    suggestions = generate_suggestions(
        password_length=6, composition=_STRONG_COMPOSITION, findings=[]
    )

    assert any("at least 12 characters" in s for s in suggestions)


def test_long_password_does_not_trigger_length_suggestion() -> None:
    """A password at or above the recommended length should not be flagged."""
    suggestions = generate_suggestions(
        password_length=16, composition=_STRONG_COMPOSITION, findings=[]
    )

    assert not any("at least 12 characters" in s for s in suggestions)


def test_missing_character_classes_each_produce_a_suggestion() -> None:
    """A lowercase-only password should suggest adding every missing class."""
    suggestions = generate_suggestions(
        password_length=16, composition=_LOWERCASE_ONLY_COMPOSITION, findings=[]
    )

    assert any("uppercase" in s for s in suggestions)
    assert any("digit" in s for s in suggestions)
    assert any("symbol" in s for s in suggestions)


def test_all_character_classes_present_has_no_composition_suggestions() -> None:
    """A password with every character class should get no class-related tips."""
    suggestions = generate_suggestions(
        password_length=16, composition=_STRONG_COMPOSITION, findings=[]
    )

    assert not any("uppercase" in s for s in suggestions)
    assert not any("digit" in s for s in suggestions)
    assert not any("symbol" in s for s in suggestions)


def test_each_finding_category_produces_correct_suggestion_text() -> None:
    """Each known finding category should map to its specific suggestion."""
    for category, expected_phrase in [
        ("dictionary", "common words"),
        ("repeated", "repeating"),
        ("sequential", "sequential patterns"),
    ]:
        findings = [PatternFinding(category=category, description="", matched_text="")]
        suggestions = generate_suggestions(16, _STRONG_COMPOSITION, findings)

        assert any(expected_phrase in s for s in suggestions)


def test_duplicate_findings_produce_only_one_suggestion() -> None:
    """Multiple findings of the same category should not repeat suggestions."""
    findings = [
        PatternFinding(category="dictionary", description="", matched_text="a"),
        PatternFinding(category="dictionary", description="", matched_text="b"),
    ]

    suggestions = generate_suggestions(16, _STRONG_COMPOSITION, findings)
    dictionary_suggestions = [s for s in suggestions if "common words" in s]

    assert len(dictionary_suggestions) == 1


def test_unrecognized_finding_category_is_skipped_without_error() -> None:
    """An unknown finding category should not crash or produce a blank suggestion."""
    findings = [
        PatternFinding(category="mystery_category", description="", matched_text="")
    ]

    suggestions = generate_suggestions(16, _STRONG_COMPOSITION, findings)

    assert "" not in suggestions


def test_strong_password_returns_only_positive_message() -> None:
    """A password with no weaknesses should get one affirming message, not an empty list."""
    suggestions = generate_suggestions(
        password_length=16, composition=_STRONG_COMPOSITION, findings=[]
    )

    assert len(suggestions) == 1
    assert "strong" in suggestions[0].lower()