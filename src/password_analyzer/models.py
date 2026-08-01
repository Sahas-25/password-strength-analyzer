"""Shared data models for the Password Strength Analyzer.

These dataclasses define the typed "contracts" that every analyzer
module (entropy, char detection, pattern detection, dictionary
checking, crack time estimation, scoring) communicates through.

Keeping this file free of business logic is intentional: it should
only describe *shapes* of data, never compute anything.
"""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class CharacterComposition:
    """Describes which character classes a password contains.

    Attributes:
        has_lowercase: True if the password contains a-z.
        has_uppercase: True if the password contains A-Z.
        has_digits: True if the password contains 0-9.
        has_symbols: True if the password contains non-alphanumeric
            characters (e.g. !@#$%).
        pool_size: The estimated size of the character pool implied
            by the classes present (e.g. 26 for lowercase-only,
            62 for mixed-case + digits). Used later for entropy math.
    """

    has_lowercase: bool
    has_uppercase: bool
    has_digits: bool
    has_symbols: bool
    pool_size: int


@dataclass(frozen=True)
class PatternFinding:
    """A single weakness detected in a password.

    Attributes:
        category: Short machine-friendly label, e.g. "repeated",
            "sequential", or "dictionary".
        description: Human-readable explanation shown in the CLI.
        matched_text: The exact substring that triggered the finding.
    """

    category: str
    description: str
    matched_text: str


@dataclass(frozen=True)
class CrackTimeEstimate:
    """Estimated brute-force crack time for a password.

    Attributes:
        seconds: Raw estimated seconds to crack (used for scoring).
        human_readable: Display-friendly label, e.g. "3 hours" or
            "centuries".
    """

    seconds: float
    human_readable: str


@dataclass(frozen=True)
class AnalysisReport:
    """The complete result of analyzing a single password.

    This is the single object produced by the analysis pipeline and
    consumed by the CLI for display.

    Attributes:
        password_length: Number of characters in the analyzed password.
        entropy_bits: Estimated entropy in bits.
        composition: Character class breakdown.
        findings: All detected weaknesses (patterns, dictionary hits).
        crack_time: Estimated brute-force crack time.
        score: Final strength score from 0 (worst) to 100 (best).
        suggestions: Ordered, human-readable improvement suggestions.
    """

    password_length: int
    entropy_bits: float
    composition: CharacterComposition
    findings: list[PatternFinding] = field(default_factory=list)
    crack_time: CrackTimeEstimate | None = None
    score: int = 0
    suggestions: list[str] = field(default_factory=list)