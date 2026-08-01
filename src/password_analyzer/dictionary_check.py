"""Detection of dictionary words and known weak passwords.

Entropy and pattern checks can both be fooled by passwords that look
structurally fine (mixed case, sufficient length) but are, or contain,
common words or breached passwords -- exactly what real attackers try
first via wordlist-based cracking tools.
"""

from pathlib import Path

from password_analyzer.models import PatternFinding

_MIN_SUBSTRING_WORD_LENGTH = 4


def load_common_passwords(filepath: Path) -> set[str]:
    """Load a newline-delimited wordlist file into a lowercase set.

    A set is used instead of a list so membership checks in
    detect_dictionary_words are O(1) on average rather than O(n),
    which matters as the wordlist grows.

    Args:
        filepath: Path to a plain text file, one word per line.

    Returns:
        A set of lowercase, whitespace-stripped words. Blank lines
        are ignored.
    """
    with filepath.open("r", encoding="utf-8") as wordlist_file:
        return {line.strip().lower() for line in wordlist_file if line.strip()}


def load_default_wordlist() -> set[str]:
    """Load the wordlist packaged with this project.

    Convenience wrapper around load_common_passwords for callers (like
    the CLI) that just want the built-in list without knowing its path.

    Returns:
        The default set of common/weak passwords.
    """
    project_root = Path(__file__).resolve().parent.parent.parent
    default_path = project_root / "data" / "common_passwords.txt"
    return load_common_passwords(default_path)


def detect_dictionary_words(password: str, wordlist: set[str]) -> list[PatternFinding]:
    """Detect common/dictionary words in a password.

    Checks two cases: the whole password matching a known word
    exactly (case-insensitive), and any sufficiently long known word
    appearing as a substring anywhere in the password.

    Args:
        password: The password to inspect.
        wordlist: A set of known common/weak words, expected to
            already be lowercase (see load_common_passwords).

    Returns:
        A PatternFinding for each dictionary word detected. Contains
        at most one finding per matched word.
    """
    lowered = password.lower()
    findings: list[PatternFinding] = []

    if lowered in wordlist:
        findings.append(
            PatternFinding(
                category="dictionary",
                description=f"'{password}' is a commonly used password",
                matched_text=password,
            )
        )
        return findings

    for word in wordlist:
        if len(word) >= _MIN_SUBSTRING_WORD_LENGTH and word in lowered:
            findings.append(
                PatternFinding(
                    category="dictionary",
                    description=f"Contains the common word '{word}'",
                    matched_text=word,
                )
            )

    return findings