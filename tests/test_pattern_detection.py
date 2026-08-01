"""Unit tests for password_analyzer.pattern_detection."""

from password_analyzer.pattern_detection import (
    detect_repeated_characters,
    detect_sequential_characters,
)


def test_detects_single_repeated_run() -> None:
    """A single 3+ character repeated run should be detected."""
    findings = detect_repeated_characters("xaaay")

    assert len(findings) == 1
    assert findings[0].category == "repeated"
    assert findings[0].matched_text == "aaa"


def test_detects_multiple_repeated_runs() -> None:
    """Multiple separate repeated runs should each be reported."""
    findings = detect_repeated_characters("helllllo111")

    matched_texts = [finding.matched_text for finding in findings]
    assert "lllll" in matched_texts
    assert "111" in matched_texts
    assert len(findings) == 2


def test_double_characters_are_not_flagged_as_repeated() -> None:
    """Only 3+ repeats should count; doubles like 'll' or 'oo' should not."""
    findings = detect_repeated_characters("balloon")

    assert findings == []


def test_detects_ascending_sequential_run() -> None:
    """An ascending letter sequence should be detected."""
    findings = detect_sequential_characters("xabcdy")

    assert len(findings) == 1
    assert findings[0].category == "sequential"
    assert findings[0].matched_text == "abcd"


def test_detects_descending_sequential_run() -> None:
    """A descending letter sequence should be detected."""
    findings = detect_sequential_characters("xdcbay")

    assert len(findings) == 1
    assert findings[0].matched_text == "dcba"


def test_detects_numeric_sequential_runs() -> None:
    """Sequential detection should work for digits, not just letters."""
    ascending = detect_sequential_characters("x12345y")
    descending = detect_sequential_characters("x54321y")

    assert ascending[0].matched_text == "12345"
    assert descending[0].matched_text == "54321"


def test_normal_password_has_no_pattern_findings() -> None:
    """A non-predictable password should trigger neither detector."""
    password = "Tr0ub4dor"

    assert detect_repeated_characters(password) == []
    assert detect_sequential_characters(password) == []


def test_two_character_sequence_is_below_minimum_run_length() -> None:
    """A 2-character sequence should not be flagged (minimum run is 3)."""
    findings = detect_sequential_characters("ab")

    assert findings == []


def test_empty_password_returns_no_findings() -> None:
    """Both detectors should handle an empty password without error."""
    assert detect_repeated_characters("") == []
    assert detect_sequential_characters("") == []