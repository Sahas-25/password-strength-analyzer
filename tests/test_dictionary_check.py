"""Unit tests for password_analyzer.dictionary_check."""

from pathlib import Path

from password_analyzer.dictionary_check import (
    detect_dictionary_words,
    load_common_passwords,
)


def test_exact_match_is_case_insensitive() -> None:
    """A whole-password match should be detected regardless of case."""
    findings = detect_dictionary_words("Password", wordlist={"password"})

    assert len(findings) == 1
    assert findings[0].category == "dictionary"
    assert findings[0].matched_text == "Password"


def test_substring_match_is_detected() -> None:
    """A known word embedded inside a longer password should be caught."""
    findings = detect_dictionary_words("myDragon2024", wordlist={"dragon", "password"})

    matched_words = [finding.matched_text for finding in findings]
    assert "dragon" in matched_words


def test_strong_password_has_no_dictionary_findings() -> None:
    """A password unrelated to the wordlist should return no findings."""
    findings = detect_dictionary_words(
        "xk9$mQ2vL", wordlist={"password", "dragon", "monkey"}
    )

    assert findings == []


def test_short_words_are_not_matched_as_substrings() -> None:
    """Words shorter than the minimum length should not trigger matches."""
    findings = detect_dictionary_words("tomorrow", wordlist={"to"})

    assert findings == []


def test_exact_match_returns_single_finding_not_duplicates() -> None:
    """An exact whole-password match should short-circuit substring scanning."""
    findings = detect_dictionary_words("dragon", wordlist={"dragon"})

    assert len(findings) == 1


def test_empty_wordlist_never_matches() -> None:
    """An empty wordlist should produce no findings and not raise."""
    findings = detect_dictionary_words("anything123", wordlist=set())

    assert findings == []


def test_load_common_passwords_normalizes_file_contents(
    tmp_path: Path,
) -> None:
    """Loading a wordlist file should lowercase entries and skip blanks."""
    wordlist_file = tmp_path / "words.txt"
    wordlist_file.write_text("Password\nDRAGON\n\nMonkey\n", encoding="utf-8")

    wordlist = load_common_passwords(wordlist_file)

    assert wordlist == {"password", "dragon", "monkey"}