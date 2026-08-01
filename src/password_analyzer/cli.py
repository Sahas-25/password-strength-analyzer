"""Colorized command-line interface for the Password Strength Analyzer.

This is the only module in the project that performs I/O (reading
input, printing output). Every other module is a pure, independently
testable unit; this module's job is purely orchestration and display.
"""

import getpass

from colorama import Fore, Style
from colorama import init as colorama_init

from password_analyzer.crack_time import estimate_crack_time
from password_analyzer.dictionary_check import (
    detect_dictionary_words,
    load_default_wordlist,
)
from password_analyzer.entropy import (
    calculate_entropy_bits,
    detect_character_composition,
)
from password_analyzer.models import AnalysisReport
from password_analyzer.pattern_detection import (
    detect_repeated_characters,
    detect_sequential_characters,
)
from password_analyzer.scoring import calculate_score
from password_analyzer.suggestions import generate_suggestions

_STRONG_THRESHOLD = 80
_MODERATE_THRESHOLD = 50


def build_report(password: str, wordlist: set[str]) -> AnalysisReport:
    """Run the full analysis pipeline and assemble the final report.

    Pure orchestration: calls every analyzer module in sequence with
    no printing or other I/O, so it can be unit tested like any other
    function in this project.

    Args:
        password: The password to analyze.
        wordlist: Common/weak password set, from load_default_wordlist().

    Returns:
        A complete AnalysisReport for the password.
    """
    composition = detect_character_composition(password)
    entropy_bits = calculate_entropy_bits(password, composition)

    findings = (
        detect_repeated_characters(password)
        + detect_sequential_characters(password)
        + detect_dictionary_words(password, wordlist)
    )

    score = calculate_score(entropy_bits, findings)
    crack_time = estimate_crack_time(entropy_bits)
    suggestions = generate_suggestions(len(password), composition, findings)

    return AnalysisReport(
        password_length=len(password),
        entropy_bits=entropy_bits,
        composition=composition,
        findings=findings,
        crack_time=crack_time,
        score=score,
        suggestions=suggestions,
    )


def _score_color(score: int) -> str:
    """Choose a colorama color code for a given score tier.

    Args:
        score: The 0-100 strength score.

    Returns:
        An ANSI color code string from colorama.Fore.
    """
    if score >= _STRONG_THRESHOLD:
        return Fore.GREEN
    if score >= _MODERATE_THRESHOLD:
        return Fore.YELLOW
    return Fore.RED


def _score_label(score: int) -> str:
    """Choose a human-readable label for a given score tier.

    Args:
        score: The 0-100 strength score.

    Returns:
        "Strong", "Moderate", or "Weak".
    """
    if score >= _STRONG_THRESHOLD:
        return "Strong"
    if score >= _MODERATE_THRESHOLD:
        return "Moderate"
    return "Weak"


def render_report(report: AnalysisReport) -> None:
    """Print a colorized, human-readable analysis report.

    Args:
        report: The AnalysisReport to display.
    """
    color = _score_color(report.score)
    label = _score_label(report.score)

    print(f"\n{Style.BRIGHT}Password Strength Report{Style.RESET_ALL}")
    print(f"{color}Score: {report.score}/100 ({label}){Style.RESET_ALL}")
    print(f"Entropy: {report.entropy_bits:.1f} bits")

    if report.crack_time is not None:
        print(f"Estimated crack time: {report.crack_time.human_readable}")

    if report.findings:
        print(f"\n{Fore.RED}Weaknesses found:{Style.RESET_ALL}")
        for finding in report.findings:
            print(f"  - {finding.description}")

    print(f"\n{Style.BRIGHT}Suggestions:{Style.RESET_ALL}")
    for suggestion in report.suggestions:
        print(f"  - {suggestion}")
    print()


def main() -> None:
    """Entry point for the password-analyzer CLI command."""
    colorama_init(autoreset=True)

    password = getpass.getpass("Enter a password to analyze: ")
    wordlist = load_default_wordlist()

    report = build_report(password, wordlist)
    render_report(report)


if __name__ == "__main__":
    main()