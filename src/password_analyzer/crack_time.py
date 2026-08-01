"""Brute-force crack time estimation.

Entropy in bits is mathematically precise but not intuitive. This
module translates entropy into an estimated crack time under
different realistic attack scenarios, since "guesses per second"
varies enormously depending on how a password is attacked.
"""

import math

from password_analyzer.models import CrackTimeEstimate

# Guesses-per-second estimates for common real-world attack scenarios.
# These are deliberately named and separated rather than using a single
# hardcoded rate, since the "right" number depends heavily on context:
# an online login form is rate-limited, while an offline attack against
# a leaked, poorly-hashed database can run at billions of guesses/sec.
GUESSES_PER_SECOND: dict[str, float] = {
    "online_rate_limited": 10,  # login form with lockout/throttling
    "online_unthrottled": 1_000,  # login form with weak/no rate limiting
    "offline_slow_hash": 10_000,  # leaked DB hashed with bcrypt/Argon2
    "offline_fast_hash_gpu": 10_000_000_000,  # leaked DB, unsalted MD5/SHA1, GPU
}

_DEFAULT_SCENARIO = "offline_slow_hash"

_TIME_UNITS = (
    ("century", 100 * 365 * 86_400),
    ("year", 365 * 86_400),
    ("month", 30 * 86_400),
    ("day", 86_400),
    ("hour", 3_600),
    ("minute", 60),
    ("second", 1),
)


def estimate_crack_time_seconds(
    entropy_bits: float, guesses_per_second: float
) -> float:
    """Estimate seconds to crack a password of given entropy.

    Assumes an attacker on average finds the password after searching
    half the total keyspace (2^entropy_bits), a standard refinement
    over assuming the full keyspace must always be exhausted.

    Args:
        entropy_bits: Estimated password entropy in bits.
        guesses_per_second: Attacker's assumed guess rate.

    Returns:
        Estimated seconds to crack. Returns math.inf if the keyspace
        is too large to represent as a float (effectively uncrackable).

    Raises:
        ValueError: If guesses_per_second is not positive.
    """
    if guesses_per_second <= 0:
        raise ValueError("guesses_per_second must be positive")

    try:
        keyspace = 2**entropy_bits
        return (keyspace / 2) / guesses_per_second
    except OverflowError:
        return math.inf


def format_crack_time(seconds: float) -> str:
    """Convert raw seconds into a human-readable duration string.

    Args:
        seconds: Estimated crack time in seconds.

    Returns:
        A human-readable string, e.g. "3 seconds", "14 years", or
        "centuries (effectively uncrackable)" for very large values.
    """
    if seconds == math.inf:
        return "centuries (effectively uncrackable)"
    if seconds < 1:
        return "instantly"

    for unit_name, unit_seconds in _TIME_UNITS:
        if seconds >= unit_seconds:
            value = round(seconds / unit_seconds)
            if unit_name == "century" and value > 1000:
                return "centuries (effectively uncrackable)"
            if value == 1:
                return f"1 {unit_name}"
            unit_plural = "centuries" if unit_name == "century" else f"{unit_name}s"
            return f"{value} {unit_plural}"

    return "instantly"


def estimate_crack_time(
    entropy_bits: float, scenario: str = _DEFAULT_SCENARIO
) -> CrackTimeEstimate:
    """Estimate crack time for a password under a named attack scenario.

    Args:
        entropy_bits: Estimated password entropy in bits.
        scenario: Key into GUESSES_PER_SECOND describing the assumed
            attack context. Defaults to a realistic offline attack
            against a properly slow-hashed password database.

    Returns:
        A CrackTimeEstimate with both the raw seconds and a
        human-readable label.

    Raises:
        ValueError: If scenario is not a recognized key.
    """
    if scenario not in GUESSES_PER_SECOND:
        valid = ", ".join(GUESSES_PER_SECOND)
        raise ValueError(f"Unknown scenario '{scenario}'. Valid options: {valid}")

    guesses_per_second = GUESSES_PER_SECOND[scenario]
    seconds = estimate_crack_time_seconds(entropy_bits, guesses_per_second)

    return CrackTimeEstimate(seconds=seconds, human_readable=format_crack_time(seconds))