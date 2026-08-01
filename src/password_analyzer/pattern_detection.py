"""Detection of repeated and sequential character patterns.

Entropy alone cannot distinguish a random string from a predictable
one of the same length and character pool (e.g. "abcdefgh" vs.
"hqxmzpfr"). This module catches the specific weaknesses attackers
try first: runs of repeated characters and runs of sequential
characters (ascending or descending), each 3 or more characters long.
"""

from collections.abc import Callable

from password_analyzer.models import PatternFinding

_MIN_RUN_LENGTH = 3


def _find_runs(
    password: str, continues_run: Callable[[str, str], bool]
) -> list[tuple[int, int]]:
    """Find index ranges of runs of at least _MIN_RUN_LENGTH characters.

    A "run" is a maximal sequence of characters where each consecutive
    pair satisfies `continues_run`. This shared scanning logic powers
    both repeated-character and sequential-character detection.

    Args:
        password: The password to scan.
        continues_run: Given two adjacent characters (prev, curr),
            returns True if they continue the same run.

    Returns:
        A list of (start, end) index pairs, where end is exclusive,
        for each run meeting the minimum length.
    """
    runs: list[tuple[int, int]] = []
    if len(password) < _MIN_RUN_LENGTH:
        return runs

    run_start = 0
    for i in range(1, len(password)):
        if not continues_run(password[i - 1], password[i]):
            if i - run_start >= _MIN_RUN_LENGTH:
                runs.append((run_start, i))
            run_start = i

    if len(password) - run_start >= _MIN_RUN_LENGTH:
        runs.append((run_start, len(password)))

    return runs


def detect_repeated_characters(password: str) -> list[PatternFinding]:
    """Detect runs of the same character repeated 3+ times in a row.

    Args:
        password: The password to inspect.

    Returns:
        A PatternFinding for each repeated-character run found.
    """
    runs = _find_runs(password, continues_run=lambda prev, curr: prev == curr)

    return [
        PatternFinding(
            category="repeated",
            description=f"'{password[start:end]}' is repeated {end - start} times in a row",
            matched_text=password[start:end],
        )
        for start, end in runs
    ]


def detect_sequential_characters(password: str) -> list[PatternFinding]:
    """Detect runs of 3+ ascending or descending sequential characters.

    Covers patterns like "abcd", "1234" (ascending) and "dcba", "4321"
    (descending), based on character code order.

    Args:
        password: The password to inspect.

    Returns:
        A PatternFinding for each sequential run found.
    """
    ascending = _find_runs(
        password, continues_run=lambda prev, curr: ord(curr) - ord(prev) == 1
    )
    descending = _find_runs(
        password, continues_run=lambda prev, curr: ord(prev) - ord(curr) == 1
    )

    return [
        PatternFinding(
            category="sequential",
            description=f"'{password[start:end]}' is a sequential character pattern",
            matched_text=password[start:end],
        )
        for start, end in ascending + descending
    ]