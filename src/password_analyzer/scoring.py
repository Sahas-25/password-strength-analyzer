"""Password strength scoring.

Combines entropy and all detected weaknesses (repeated patterns,
sequential patterns, dictionary words) into a single 0-100 score.
This is the module where every other analyzer's output gets tied
together into one actionable number.
"""

from password_analyzer.models import PatternFinding

# Checkpoints mapping entropy bits to a base score, using linear
# interpolation between them. Checkpoints are easier to reason about
# and tune than a single formula, and each point can be justified
# against a real-world password example:
#   0 bits   -> 0    (empty password)
#   28 bits  -> 25   (weak 6-8 char password, e.g. lowercase only)
#   60 bits  -> 70   (decent 10-12 char password, mixed character types)
#   100 bits -> 100  (long, high-diversity password)
_ENTROPY_SCORE_CHECKPOINTS: list[tuple[float, float]] = [
    (0, 0),
    (28, 25),
    (60, 70),
    (100, 100),
]

# Points subtracted per finding, by category. Dictionary matches are
# weighted heaviest since they represent the most exploitable
# real-world weakness (see dictionary_check.py). Unknown categories
# fall back to a moderate default penalty rather than being ignored.
_FINDING_PENALTIES: dict[str, int] = {
    "dictionary": 35,
    "sequential": 15,
    "repeated": 15,
}
_DEFAULT_PENALTY = 10


def _score_from_entropy(entropy_bits: float) -> float:
    """Map entropy bits to a base 0-100 score via checkpoint interpolation.

    Args:
        entropy_bits: Estimated password entropy in bits.

    Returns:
        A base score between 0 and 100, before penalties are applied.
    """
    checkpoints = _ENTROPY_SCORE_CHECKPOINTS

    if entropy_bits <= checkpoints[0][0]:
        return checkpoints[0][1]
    if entropy_bits >= checkpoints[-1][0]:
        return checkpoints[-1][1]

    for (low_bits, low_score), (high_bits, high_score) in zip(
        checkpoints, checkpoints[1:]
    ):
        if low_bits <= entropy_bits <= high_bits:
            fraction = (entropy_bits - low_bits) / (high_bits - low_bits)
            return low_score + fraction * (high_score - low_score)

    return checkpoints[-1][1]  # unreachable, satisfies type checker


def _penalty_for_findings(findings: list[PatternFinding]) -> int:
    """Sum score penalties across all detected findings.

    Args:
        findings: All PatternFinding instances detected for a password.

    Returns:
        Total points to subtract from the base score.
    """
    return sum(
        _FINDING_PENALTIES.get(finding.category, _DEFAULT_PENALTY)
        for finding in findings
    )


def calculate_score(entropy_bits: float, findings: list[PatternFinding]) -> int:
    """Calculate the final 0-100 password strength score.

    Combines an entropy-based base score with penalties for every
    detected weakness, then clamps the result to a valid 0-100 range.

    Args:
        entropy_bits: Estimated password entropy in bits.
        findings: All detected weaknesses (repeated, sequential,
            dictionary matches).

    Returns:
        An integer strength score from 0 (worst) to 100 (best).
    """
    base_score = _score_from_entropy(entropy_bits)
    penalty = _penalty_for_findings(findings)
    final_score = base_score - penalty

    return int(max(0, min(100, round(final_score))))