"""Human-readable password improvement suggestions.

A numeric score tells a user their password is weak; this module
tells them what to actually do about it. Suggestions are generated
from simple, independent rules so new rules can be added without
touching existing ones.
"""

from password_analyzer.models import CharacterComposition, PatternFinding

_MIN_RECOMMENDED_LENGTH = 12

_FINDING_SUGGESTIONS: dict[str, str] = {
    "dictionary": "Avoid common words or well-known passwords.",
    "repeated": "Avoid repeating the same character multiple times in a row.",
    "sequential": "Avoid sequential patterns like 'abcd' or '1234'.",
}

_ALL_STRONG_MESSAGE = "This password looks strong. No major weaknesses found."


def _suggest_for_composition(
    composition: CharacterComposition, password_length: int
) -> list[str]:
    """Generate suggestions based on length and missing character classes.

    Args:
        composition: The password's character class breakdown.
        password_length: Number of characters in the password.

    Returns:
        A list of suggestion strings, empty if nothing to improve here.
    """
    suggestions: list[str] = []

    if password_length < _MIN_RECOMMENDED_LENGTH:
        suggestions.append(
            f"Use at least {_MIN_RECOMMENDED_LENGTH} characters for stronger protection."
        )
    if not composition.has_uppercase:
        suggestions.append("Add at least one uppercase letter.")
    if not composition.has_lowercase:
        suggestions.append("Add at least one lowercase letter.")
    if not composition.has_digits:
        suggestions.append("Add at least one digit.")
    if not composition.has_symbols:
        suggestions.append("Add at least one symbol (e.g. !, @, #, %).")

    return suggestions


def _suggest_for_findings(findings: list[PatternFinding]) -> list[str]:
    """Generate deduplicated suggestions based on detected weaknesses.

    Multiple findings of the same category (e.g. two dictionary word
    matches) produce only one suggestion, not a repeated one.

    Args:
        findings: All detected weaknesses for the password.

    Returns:
        A list of suggestion strings, one per unique finding category.
    """
    categories_seen = {finding.category for finding in findings}

    return [
        _FINDING_SUGGESTIONS[category]
        for category in categories_seen
        if category in _FINDING_SUGGESTIONS
    ]


def generate_suggestions(
    password_length: int,
    composition: CharacterComposition,
    findings: list[PatternFinding],
) -> list[str]:
    """Generate all improvement suggestions for a password.

    Args:
        password_length: Number of characters in the password.
        composition: The password's character class breakdown.
        findings: All detected weaknesses for the password.

    Returns:
        A list of human-readable suggestions. If there is nothing to
        improve, returns a single positive-reinforcement message
        instead of an empty list.
    """
    suggestions = _suggest_for_composition(
        composition, password_length
    ) + _suggest_for_findings(findings)

    return suggestions if suggestions else [_ALL_STRONG_MESSAGE]