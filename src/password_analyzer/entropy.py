"""Password entropy calculation.

Entropy is the standard measure of password unpredictability, expressed
in bits. It answers: "how many guesses, in the worst case, would a
brute-force attacker need to try?" A higher bit count means an
exponentially larger search space.
"""

import math
import string

from password_analyzer.models import CharacterComposition

_LOWERCASE_POOL = 26
_UPPERCASE_POOL = 26
_DIGIT_POOL = 10
_SYMBOL_POOL = 32  # common keyboard symbols, e.g. !@#$%^&*()-_=+[]{};:'",.<>/?


def detect_character_composition(password: str) -> CharacterComposition:
    """Detect which character classes are present in a password.

    Also computes the implied character pool size, i.e. how many
    distinct characters an attacker would need to try per position
    in a worst-case brute-force attack.

    Args:
        password: The password to inspect.

    Returns:
        A CharacterComposition describing which classes are present
        and the resulting pool size.
    """
    has_lowercase = any(char in string.ascii_lowercase for char in password)
    has_uppercase = any(char in string.ascii_uppercase for char in password)
    has_digits = any(char in string.digits for char in password)
    has_symbols = any(
        char not in string.ascii_letters and char not in string.digits
        for char in password
    )

    pool_size = (
        (_LOWERCASE_POOL if has_lowercase else 0)
        + (_UPPERCASE_POOL if has_uppercase else 0)
        + (_DIGIT_POOL if has_digits else 0)
        + (_SYMBOL_POOL if has_symbols else 0)
    )

    return CharacterComposition(
        has_lowercase=has_lowercase,
        has_uppercase=has_uppercase,
        has_digits=has_digits,
        has_symbols=has_symbols,
        pool_size=pool_size,
    )


def calculate_entropy_bits(password: str, composition: CharacterComposition) -> float:
    """Calculate worst-case brute-force entropy in bits.

    Uses the standard formula: entropy = length * log2(pool_size).
    This assumes an attacker does not know which character classes
    were excluded, so they must search the full implied pool at
    every position.

    Args:
        password: The password being analyzed (only its length is used).
        composition: The character composition, providing pool_size.

    Returns:
        Estimated entropy in bits. Returns 0.0 for an empty password
        or a zero-size pool (both degenerate cases).
    """
    if not password or composition.pool_size == 0:
        return 0.0

    return len(password) * math.log2(composition.pool_size)