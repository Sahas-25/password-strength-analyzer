"""Unit tests for password_analyzer.scoring."""

from password_analyzer.models import PatternFinding
from password_analyzer.scoring import calculate_score


def test_zero_entropy_and_no_findings_scores_zero() -> None:
    """No entropy and no findings should produce the lowest score."""
    assert calculate_score(entropy_bits=0, findings=[]) == 0


def test_score_matches_exact_checkpoint_value() -> None:
    """Entropy exactly at a defined checkpoint should match it exactly."""
    assert calculate_score(entropy_bits=28, findings=[]) == 25


def test_score_interpolates_linearly_between_checkpoints() -> None:
    """Entropy halfway between two checkpoints should score halfway between."""
    # Between checkpoints (28, 25) and (60, 70): midpoint bits = 44
    score = calculate_score(entropy_bits=44, findings=[])

    expected_midpoint = (25 + 70) / 2
    assert abs(score - expected_midpoint) <= 1  # allow for integer rounding


def test_very_high_entropy_clamps_at_one_hundred() -> None:
    """Entropy far beyond the last checkpoint should still cap at 100."""
    assert calculate_score(entropy_bits=500, findings=[]) == 100


def test_dictionary_finding_penalizes_more_than_pattern_findings() -> None:
    """A dictionary match should reduce the score more than a pattern match."""
    base_entropy = 60
    dictionary_finding = [
        PatternFinding(category="dictionary", description="", matched_text="")
    ]
    repeated_finding = [
        PatternFinding(category="repeated", description="", matched_text="")
    ]

    score_with_dictionary = calculate_score(base_entropy, dictionary_finding)
    score_with_repeated = calculate_score(base_entropy, repeated_finding)

    assert score_with_dictionary < score_with_repeated


def test_score_never_drops_below_zero() -> None:
    """Many stacked penalties on low entropy should clamp at 0, not go negative."""
    many_findings = [
        PatternFinding(category="dictionary", description="", matched_text="")
        for _ in range(5)
    ]

    assert calculate_score(entropy_bits=5, findings=many_findings) == 0


def test_unknown_finding_category_uses_default_penalty() -> None:
    """A finding with an unrecognized category should still reduce the score."""
    unknown_finding = [
        PatternFinding(category="not_a_real_category", description="", matched_text="")
    ]

    score_with_unknown = calculate_score(60, unknown_finding)
    score_without = calculate_score(60, [])

    assert score_with_unknown < score_without


def test_score_return_type_is_int() -> None:
    """The final score should always be an int, not a float."""
    score = calculate_score(entropy_bits=44, findings=[])

    assert isinstance(score, int)