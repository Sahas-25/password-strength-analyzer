"""Unit tests for password_analyzer.cli.

Only build_report() is tested here, since it is the sole pure
function in cli.py. render_report() and main() perform I/O
(printing, reading terminal input) and are intentionally left to
manual/smoke testing rather than brittle output-string assertions.
"""

from password_analyzer.cli import build_report


def test_report_fields_are_populated_for_a_typical_password() -> None:
    """A normal password should produce a fully populated report."""
    report = build_report("Tr0ub4dor&3", wordlist=set())

    assert report.password_length == len("Tr0ub4dor&3")
    assert report.entropy_bits > 0
    assert isinstance(report.score, int)
    assert 0 <= report.score <= 100


def test_weak_common_password_produces_findings_and_low_score() -> None:
    """A password matching the wordlist should score low with findings."""
    report = build_report("password", wordlist={"password"})

    assert len(report.findings) >= 1
    assert report.score < 50


def test_strong_random_password_has_no_findings_and_high_score() -> None:
    """A strong password absent from the wordlist should score high."""
    report = build_report("xK9$mQ2vL#7pZ4nR", wordlist={"password", "dragon"})

    assert report.findings == []
    assert report.score >= 80


def test_crack_time_is_populated_on_the_report() -> None:
    """The report's crack_time field should never be left unset."""
    report = build_report("anypassword123", wordlist=set())

    assert report.crack_time is not None
    assert report.crack_time.human_readable != ""


def test_suggestions_are_never_empty() -> None:
    """Even a strong password should return at least one suggestion/message."""
    report = build_report("xK9$mQ2vL#7pZ4nR", wordlist=set())

    assert len(report.suggestions) >= 1