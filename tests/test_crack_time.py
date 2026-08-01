"""Unit tests for password_analyzer.crack_time."""

import math

import pytest

from password_analyzer.crack_time import (
    GUESSES_PER_SECOND,
    estimate_crack_time,
    estimate_crack_time_seconds,
    format_crack_time,
)


def test_higher_entropy_takes_longer_to_crack() -> None:
    """More entropy bits should always mean a longer crack time."""
    low = estimate_crack_time_seconds(entropy_bits=10, guesses_per_second=1000)
    high = estimate_crack_time_seconds(entropy_bits=40, guesses_per_second=1000)

    assert high > low


def test_faster_guess_rate_reduces_crack_time() -> None:
    """A higher guesses_per_second should reduce the estimated time."""
    slow_attacker = estimate_crack_time_seconds(entropy_bits=30, guesses_per_second=10)
    fast_attacker = estimate_crack_time_seconds(
        entropy_bits=30, guesses_per_second=10_000_000
    )

    assert fast_attacker < slow_attacker


def test_zero_or_negative_guess_rate_raises() -> None:
    """A non-positive guess rate is invalid and should raise ValueError."""
    with pytest.raises(ValueError):
        estimate_crack_time_seconds(entropy_bits=20, guesses_per_second=0)


def test_extreme_entropy_returns_infinity_not_crash() -> None:
    """Very large entropy should degrade gracefully to infinity."""
    seconds = estimate_crack_time_seconds(entropy_bits=10_000, guesses_per_second=1)

    assert seconds == math.inf


def test_format_crack_time_handles_each_unit_scale() -> None:
    """format_crack_time should pick an appropriate, correctly pluralized unit."""
    assert format_crack_time(0.5) == "instantly"
    assert format_crack_time(1) == "1 second"
    assert format_crack_time(120) == "2 minutes"
    assert format_crack_time(7200) == "2 hours"
    assert format_crack_time(2 * 86_400) == "2 days"


def test_format_crack_time_pluralizes_century_correctly() -> None:
    """The irregular plural 'centuries' should be used, not 'centurys'."""
    seconds_in_40_centuries = 40 * 100 * 365 * 86_400

    assert format_crack_time(seconds_in_40_centuries) == "40 centuries"


def test_format_crack_time_caps_very_large_values() -> None:
    """Extremely large durations should report as effectively uncrackable."""
    assert format_crack_time(math.inf) == "centuries (effectively uncrackable)"


def test_estimate_crack_time_uses_named_scenario_rates() -> None:
    """A faster named scenario should yield a shorter estimate than a slower one."""
    fast_scenario = estimate_crack_time(
        entropy_bits=40, scenario="offline_fast_hash_gpu"
    )
    slow_scenario = estimate_crack_time(entropy_bits=40, scenario="online_rate_limited")

    assert fast_scenario.seconds < slow_scenario.seconds


def test_estimate_crack_time_rejects_unknown_scenario() -> None:
    """An unrecognized scenario name should raise a clear ValueError."""
    with pytest.raises(ValueError):
        estimate_crack_time(entropy_bits=40, scenario="not_a_real_scenario")


def test_all_defined_scenarios_produce_valid_estimates() -> None:
    """Every entry in GUESSES_PER_SECOND should work without error."""
    for scenario in GUESSES_PER_SECOND:
        result = estimate_crack_time(entropy_bits=50, scenario=scenario)

        assert result.seconds >= 0
        assert isinstance(result.human_readable, str)